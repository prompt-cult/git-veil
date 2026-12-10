//! Deterministic tar.gz directory archive core.
//!
//! A tracked directory is one git-veil secret. Its tree is packed into a
//! deterministic tar stream (the tar container is written in-house so
//! every header byte is fixed) and compressed once with gzip using a
//! fixed header. The compressed bytes are encrypted by the command layer
//! through the existing per-file age path; the archive itself carries no
//! encryption of its own.
//!
//! Format (design `docs/src/design.md`, "Deterministic directory archive"):
//!
//! - Entries are emitted in bytewise repo-relative path order with `/`
//!   separators only. The tracked root itself is not prepended.
//! - mtime, uid, and gid are fixed at zero; uname and gname are empty.
//! - Directories get mode 0755; files get 0755 when any executable bit
//!   is set, otherwise 0644.
//! - Gzip: mtime zero, OS byte unknown, no filename, no comment.
//! - Symlinks, hard links, special files, absolute paths, Windows drive
//!   and UNC forms, empty components, `.`/`..`, duplicate names, and
//!   file/directory prefix collisions are rejected.
//! - At most 100,000 entries and 256 MiB of uncompressed content, before
//!   packing and before extraction.
//!
//! Exit codes: 70 for resource refusal, 71 for unsafe paths, 74 for
//! malformed or unsupported archives (see `crate::exit_codes`).

use anyhow::{bail, Context, Result};
use flate2::{Compression, Decompress, FlushDecompress, GzBuilder, Status};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::archive_valid::canonical_archive_name;
use crate::exit_codes::{coded, ExitCode};

pub use crate::archive_valid::{EntryKind, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ENTRIES};

/// The tar block size.
const TAR_BLOCK: usize = 512;

/// The inflate scratch buffer size. A fixed 64 KiB scratch keeps the
/// decompression loop's memory bounded and independent of the output
/// accumulator's growth.
const SCRATCH_BYTES: usize = 64 * 1024;

/// One uncompressed file entry, as walked from disk.
#[derive(Debug, Clone)]
pub struct TreeEntry {
    /// The path relative to the tracked root.
    pub path: PathBuf,
    /// The entry kind (always a file or a directory).
    pub kind: EntryKind,
    /// Whether the file had any executable bit set.
    pub executable: bool,
    /// File content (empty for directories).
    pub content: Vec<u8>,
}

/// One normalized archive entry after strict validation.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    /// The canonical archive-relative path.
    pub path: PathBuf,
    /// The entry kind (always a file or a directory).
    pub kind: EntryKind,
    /// Whether the file has any executable bit set.
    pub executable: bool,
    /// File content (empty for directories).
    pub content: Vec<u8>,
}

impl ArchiveEntry {
    /// The normalized mode for this entry: directories 0755; files 0755
    /// when any executable bit is set, otherwise 0644.
    pub fn mode(&self) -> u32 {
        match self.kind {
            EntryKind::File if self.executable => 0o755,
            EntryKind::File => 0o644,
            EntryKind::Directory => 0o755,
            EntryKind::Symlink | EntryKind::Special => 0,
        }
    }
}

/// A validated directory archive.
#[derive(Debug, Clone, Default)]
pub struct Archive {
    /// The validated entries, in bytewise path order.
    pub entries: Vec<ArchiveEntry>,
}

impl Archive {
    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the archive has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The relative paths of every file entry, in archive order.
    pub fn file_paths(&self) -> Vec<PathBuf> {
        self.entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .map(|entry| entry.path.clone())
            .collect()
    }
}

/// The bounded decompression budget: the largest compressed tar a valid
/// archive can produce is `MAX_ARCHIVE_BYTES` of file content plus one
/// 512-byte header per entry (with 100,000 entries) plus the two
/// terminator blocks. Anything larger is a resource refusal, not a
/// malformed archive.
const UNCOMPRESSED_BUDGET: u64 =
    MAX_ARCHIVE_BYTES + (MAX_ARCHIVE_ENTRIES as u64 + 1) * TAR_BLOCK as u64 + 2 * TAR_BLOCK as u64;

/// Walks a tracked directory without following symlinks and returns its
/// regular files and directories with their content.
///
/// Refuses (exit 71): a symlink root, symlinks anywhere in the tree,
/// hard-linked files, non-regular files, and paths that cannot be
/// represented in the deterministic tar format.
///
/// Refuses (exit 70) before packing: more than `MAX_ARCHIVE_ENTRIES`
/// entries or more than `MAX_ARCHIVE_BYTES` of uncompressed content.
pub fn walk_tracked_directory(root: &Path) -> Result<Vec<TreeEntry>> {
    let metadata = fs::symlink_metadata(root)
        .with_context(|| format!("Failed to stat tracked directory: {}", root.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "tracked directory is a symlink. Refusing to read: {}",
                root.display()
            ),
        ));
    }
    if !metadata.is_dir() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!("tracked path is not a directory: {}", root.display()),
        ));
    }
    let mut entries = Vec::new();
    let mut total_content = 0u64;
    walk_children(root, Path::new(""), &mut entries, &mut total_content)?;
    Ok(entries)
}

/// Walks a tracked directory without following symlinks and refuses
/// symlinks, hard links, and non-regular files anywhere in the tree.
///
/// This is the add-time / allow-time validation counterpart of
/// [`walk_tracked_directory`]: it enforces the same path-safety rules but
/// reads no file content and enforces no archive resource limits, which
/// are hide/pack-time concerns.
pub fn validate_tracked_directory(root: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(root)
        .with_context(|| format!("Failed to stat tracked directory: {}", root.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "tracked directory is a symlink. Refusing to read: {}",
                root.display()
            ),
        ));
    }
    if !metadata.is_dir() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!("tracked path is not a directory: {}", root.display()),
        ));
    }
    validate_children(root, Path::new(""))
}

fn validate_children(root: &Path, relative: &Path) -> Result<()> {
    let dir = fs::read_dir(root.join(relative)).with_context(|| {
        format!(
            "Failed to read directory: {}",
            root.join(relative).display()
        )
    })?;
    for child in dir {
        let child = child?;
        let child_relative = relative.join(child.file_name());
        let metadata = fs::symlink_metadata(root.join(&child_relative)).with_context(|| {
            format!(
                "Failed to stat tree entry: {}",
                root.join(&child_relative).display()
            )
        })?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "directory contains a symlink. Refusing to pack: {}",
                    child_relative.display()
                ),
            ));
        }
        if file_type.is_dir() {
            validate_children(root, &child_relative)?;
        } else if file_type.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() > 1 {
                    return Err(coded(
                        ExitCode::UnsafePath,
                        format!(
                            "directory contains a hard-linked file. Refusing to pack: {}",
                            child_relative.display()
                        ),
                    ));
                }
            }
        } else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "directory contains a non-regular file. Refusing to pack: {}",
                    child_relative.display()
                ),
            ));
        }
    }
    Ok(())
}

fn walk_children(
    root: &Path,
    relative: &Path,
    entries: &mut Vec<TreeEntry>,
    total_content: &mut u64,
) -> Result<()> {
    let dir = fs::read_dir(root.join(relative)).with_context(|| {
        format!(
            "Failed to read directory: {}",
            root.join(relative).display()
        )
    })?;
    for child in dir {
        let child = child?;
        let child_relative = relative.join(child.file_name());
        let metadata = fs::symlink_metadata(root.join(&child_relative)).with_context(|| {
            format!(
                "Failed to stat tree entry: {}",
                root.join(&child_relative).display()
            )
        })?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "directory contains a symlink. Refusing to pack: {}",
                    child_relative.display()
                ),
            ));
        }
        if file_type.is_dir() {
            if entries.len() >= MAX_ARCHIVE_ENTRIES {
                return Err(resource_refusal(format!(
                    "directory exceeds the {} entry limit",
                    MAX_ARCHIVE_ENTRIES
                )));
            }
            entries.push(TreeEntry {
                path: child_relative.clone(),
                kind: EntryKind::Directory,
                executable: false,
                content: Vec::new(),
            });
            walk_children(root, &child_relative, entries, total_content)?;
        } else if file_type.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() > 1 {
                    return Err(coded(
                        ExitCode::UnsafePath,
                        format!(
                            "directory contains a hard-linked file. Refusing to pack: {}",
                            child_relative.display()
                        ),
                    ));
                }
            }
            if *total_content + metadata.len() > MAX_ARCHIVE_BYTES {
                return Err(resource_refusal(format!(
                    "directory content exceeds the {} byte limit",
                    MAX_ARCHIVE_BYTES
                )));
            }
            let content = fs::read(root.join(&child_relative)).with_context(|| {
                format!(
                    "Failed to read tree file: {}",
                    root.join(&child_relative).display()
                )
            })?;
            *total_content += content.len() as u64;
            if entries.len() >= MAX_ARCHIVE_ENTRIES {
                return Err(resource_refusal(format!(
                    "directory exceeds the {} entry limit",
                    MAX_ARCHIVE_ENTRIES
                )));
            }
            entries.push(TreeEntry {
                path: child_relative,
                kind: EntryKind::File,
                executable: permissions_have_exec_bit(metadata.permissions()),
                content,
            });
        } else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "directory contains a non-regular file. Refusing to pack: {}",
                    child_relative.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Packs a tracked directory into the deterministic tar.gz payload.
///
/// The tracked root itself is not part of the archive; entries are
/// relative to it and sorted bytewise.
pub fn pack_directory(root: &Path) -> Result<Vec<u8>> {
    let (bytes, _) = pack_directory_with_files(root)?;
    Ok(bytes)
}

/// Packs a tracked directory and returns the archive bytes together with
/// the repo-tree-relative paths of exactly the file entries that were
/// packed, in archive order.
///
/// The file set is the shredding contract: hide shreds exactly these
/// paths and nothing else. It is computed from the same single walk that
/// produced the archive, so the archive and the shred set cannot drift.
pub fn pack_directory_with_files(root: &Path) -> Result<(Vec<u8>, Vec<PathBuf>)> {
    let walked = walk_tracked_directory(root)?;
    let mut named = Vec::with_capacity(walked.len());
    for entry in walked {
        let name = archive_name_for_pack(&entry.path)?;
        named.push((name, entry));
    }
    named.sort_by(|left, right| left.0.cmp(&right.0));

    let file_paths: Vec<PathBuf> = named
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::File)
        .map(|(_, entry)| entry.path.clone())
        .collect();

    let mut tar = Vec::new();
    for (name, entry) in named {
        let (kind_flag, mode) = match entry.kind {
            EntryKind::Directory => (b'5', 0o755),
            EntryKind::File => (b'0', if entry.executable { 0o755 } else { 0o644 }),
            EntryKind::Symlink | EntryKind::Special => unreachable!("walk rejects these"),
        };
        let size = entry.content.len() as u64;
        push_tar_header(&mut tar, &name, kind_flag, size, mode);
        tar.extend_from_slice(&entry.content);
        let padding = (TAR_BLOCK - (size as usize % TAR_BLOCK)) % TAR_BLOCK;
        tar.resize(tar.len() + padding, 0);
    }
    tar.extend_from_slice(&[0u8; 2 * TAR_BLOCK]);

    Ok((gzip_fixed(&tar)?, file_paths))
}

/// Removes directories that are empty, deepest first, including the root.
///
/// Used after shredding the packed file set of a directory hide. Directories
/// are inspected without following symlinks, so a symlink child can never
/// be mistaken for a directory or traversed. A directory that still holds
/// anything (a file, a symlink, or a non-empty subdirectory) is left in
/// place. Any removal failure propagates to the caller.
pub fn remove_empty_directories(root: &Path) -> Result<()> {
    for child in fs::read_dir(root)
        .with_context(|| format!("Failed to read directory: {}", root.display()))?
    {
        let child = child
            .with_context(|| format!("Failed to read a directory entry in: {}", root.display()))?;
        let metadata = fs::symlink_metadata(child.path())
            .with_context(|| format!("Failed to stat tree entry: {}", child.path().display()))?;
        if metadata.is_dir() {
            remove_empty_directories(&child.path())?;
        }
    }
    // Re-read after the recursion: the recursion may have emptied this
    // directory itself.
    let mut remaining = fs::read_dir(root)
        .with_context(|| format!("Failed to read directory: {}", root.display()))?;
    if remaining.next().is_none() {
        fs::remove_dir(root)
            .with_context(|| format!("Failed to remove empty directory: {}", root.display()))?;
    }
    Ok(())
}

/// Converts a walked native path to the canonical archive spelling.
/// Windows separators are structural; literal backslashes remain unsafe.
fn archive_name_for_pack(path: &Path) -> Result<String> {
    let name = path.to_str().ok_or_else(|| {
        coded(
            ExitCode::InvalidDirectoryArchive,
            format!(
                "tracked file name is not valid UTF-8 and cannot be archived: {}",
                path.display()
            ),
        )
    })?;
    #[cfg(windows)]
    let name = name.replace('\\', "/");
    #[cfg(not(windows))]
    let name = name.to_owned();
    if name.contains('\\') {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "tracked file name contains a backslash and cannot be archived: {}",
                path.display()
            ),
        ));
    }
    if name.len() > 100 {
        return Err(coded(
            ExitCode::InvalidDirectoryArchive,
            format!(
                "tracked path is too long for the deterministic tar format: {}",
                path.display()
            ),
        ));
    }
    Ok(name)
}

/// Writes one ustar header block. The name is guaranteed to fit in the
/// 100-byte field by `archive_name_for_pack`.
fn push_tar_header(out: &mut Vec<u8>, name: &str, kind: u8, size: u64, mode: u32) {
    let name_bytes = name.as_bytes();
    debug_assert!(name_bytes.len() <= 100);
    let mut header = [0u8; TAR_BLOCK];
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    let mode_field = format!("{:07o}\0", mode);
    let size_field = format!("{:011o}\0", size);
    header[100..108].copy_from_slice(mode_field.as_bytes());
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[148..156].fill(b' ');
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    let checksum = format!("{:06o}\0 ", sum);
    header[148..156].copy_from_slice(checksum.as_bytes());
    out.extend_from_slice(&header);
}

/// Compresses once with the fixed gzip header: mtime zero, OS byte
/// unknown, no filename, no comment.
fn gzip_fixed(tar: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(0xFF)
        .write(Vec::new(), Compression::default());
    encoder.write_all(tar)?;
    let bytes = encoder.finish()?;
    Ok(bytes)
}

/// Strictly validates the complete archive before extraction or export.
///
/// Decompresses with a bounded output budget (exit 70 when exceeded),
/// then parses the tar stream (malformed or unsupported structure exits
/// 74, unsafe names exit 71) and enforces uniqueness, prefix collisions,
/// and the resource limits.
pub fn parse_directory_archive(bytes: &[u8]) -> Result<Archive> {
    let tar = bounded_gunzip(bytes)?;
    parse_tar(&tar)
}

/// Decompresses gzip with a bounded output budget. The gzip framing is
/// parsed in-house so the stream can be validated end to end: header
/// flags, the raw DEFLATE payload, the CRC-32 and ISIZE trailer, and
/// the absence of trailing bytes.
fn bounded_gunzip(bytes: &[u8]) -> Result<Vec<u8>> {
    const MIN_GZIP: usize = 18;
    const FLAG_FEXTRA: u8 = 1 << 2;
    const FLAG_FNAME: u8 = 1 << 3;
    const FLAG_FCOMMENT: u8 = 1 << 4;
    const FLAG_FHCRC: u8 = 1 << 5;

    if bytes.len() < MIN_GZIP {
        return Err(malformed("truncated gzip stream"));
    }
    if bytes[0] != 0x1f || bytes[1] != 0x8b {
        return Err(malformed("not a gzip stream"));
    }
    if bytes[2] != 8 {
        return Err(malformed("unsupported gzip compression method"));
    }
    let flags = bytes[3];
    if flags & !(FLAG_FEXTRA | FLAG_FNAME | FLAG_FCOMMENT | FLAG_FHCRC) != 0 {
        return Err(malformed("reserved gzip flag set"));
    }

    let mut pos = 10usize;
    if flags & FLAG_FEXTRA != 0 {
        if pos + 2 > bytes.len() {
            return Err(malformed("truncated gzip extra field"));
        }
        let extra_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2 + extra_len;
        if pos > bytes.len() {
            return Err(malformed("truncated gzip extra field"));
        }
    }
    for (mask, what) in [(FLAG_FNAME, "name"), (FLAG_FCOMMENT, "comment")] {
        if flags & mask != 0 {
            while pos < bytes.len() && bytes[pos] != 0 {
                pos += 1;
            }
            if pos >= bytes.len() {
                return Err(malformed(format!("truncated gzip {what}")));
            }
            pos += 1;
        }
    }
    if flags & FLAG_FHCRC != 0 {
        pos += 2;
        if pos > bytes.len() {
            return Err(malformed("truncated gzip header CRC"));
        }
    }

    // The deflate payload is inflated through a fixed scratch buffer and
    // appended to `out`. The `Decompress::decompress` slice API writes only
    // into the buffer handed to it, so the loop drains the scratch into the
    // accumulator after every call. The gzip trailer bytes are fed to the
    // inflater too: a complete deflate stream must end exactly at the
    // trailer, so the inflated stream can be validated end to end.
    let mut decompressor = Decompress::new(false);
    let mut out = Vec::new();
    let mut scratch = vec![0u8; SCRATCH_BYTES];
    let mut input_pos = pos;
    loop {
        let before_in = decompressor.total_in();
        let before_out = decompressor.total_out();
        let status = decompressor
            .decompress(&bytes[input_pos..], &mut scratch, FlushDecompress::None)
            .map_err(|_| malformed("malformed gzip deflate stream"))?;
        let consumed = (decompressor.total_in() - before_in) as usize;
        let produced = (decompressor.total_out() - before_out) as usize;
        input_pos += consumed;
        out.extend_from_slice(&scratch[..produced]);
        if out.len() as u64 > UNCOMPRESSED_BUDGET {
            return Err(resource_refusal(
                "decrypted archive exceeds the uncompressed size budget",
            ));
        }
        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if consumed == 0 && produced == 0 {
                    return Err(malformed("truncated gzip deflate stream"));
                }
            }
            Status::BufError => {
                // The scratch filled up; drain it on the next iteration. A
                // BufError with no progress is a stuck stream.
                if consumed == 0 && produced == 0 {
                    return Err(malformed("stuck gzip deflate stream"));
                }
            }
        }
    }

    if input_pos + 8 != bytes.len() {
        return Err(malformed("truncated gzip trailer"));
    }
    let mut crc = flate2::Crc::new();
    crc.update(&out);
    let stored_crc = u32::from_le_bytes([
        bytes[input_pos],
        bytes[input_pos + 1],
        bytes[input_pos + 2],
        bytes[input_pos + 3],
    ]);
    let stored_isize = u32::from_le_bytes([
        bytes[input_pos + 4],
        bytes[input_pos + 5],
        bytes[input_pos + 6],
        bytes[input_pos + 7],
    ]);
    if stored_isize != out.len() as u32 {
        return Err(malformed("gzip size field mismatch"));
    }
    if stored_crc != crc.sum() {
        return Err(malformed("gzip CRC mismatch"));
    }
    input_pos += 8;
    if input_pos != bytes.len() {
        return Err(malformed("trailing bytes after the gzip stream"));
    }
    Ok(out)
}

/// Parses the strict tar stream. `tar` is the fully decompressed output
/// of `bounded_gunzip`.
fn parse_tar(tar: &[u8]) -> Result<Archive> {
    let mut pos = 0usize;
    let mut entries: Vec<ArchiveEntry> = Vec::new();
    let mut total_content = 0u64;
    let mut terminated = false;

    while pos < tar.len() {
        if tar.len() - pos < TAR_BLOCK {
            return Err(malformed("truncated tar stream"));
        }
        let block = &tar[pos..pos + TAR_BLOCK];
        if block.iter().all(|&byte| byte == 0) {
            if pos + 2 * TAR_BLOCK != tar.len()
                || tar[pos + TAR_BLOCK..pos + 2 * TAR_BLOCK]
                    .iter()
                    .any(|&byte| byte != 0)
            {
                return Err(malformed("invalid tar end-of-archive marker"));
            }
            terminated = true;
            break;
        }

        let header = parse_tar_header(block)?;
        if entries.len() >= MAX_ARCHIVE_ENTRIES {
            return Err(resource_refusal(format!(
                "archive exceeds the {} entry limit",
                MAX_ARCHIVE_ENTRIES
            )));
        }
        total_content = total_content
            .checked_add(header.size)
            .ok_or_else(|| resource_refusal("archive content size overflows"))?;
        if total_content > MAX_ARCHIVE_BYTES {
            return Err(resource_refusal(format!(
                "archive content exceeds the {} byte limit",
                MAX_ARCHIVE_BYTES
            )));
        }

        let data_start = pos + TAR_BLOCK;
        let padded = header.size.div_ceil(TAR_BLOCK as u64) * TAR_BLOCK as u64;
        let data_end = data_start + padded as usize;
        if data_end > tar.len() {
            return Err(malformed("truncated file data"));
        }
        let content = match header.kind {
            EntryKind::File => tar[data_start..data_start + header.size as usize].to_vec(),
            EntryKind::Directory => Vec::new(),
            EntryKind::Symlink | EntryKind::Special => unreachable!("header parser rejects these"),
        };
        entries.push(ArchiveEntry {
            path: PathBuf::from(header.name),
            kind: header.kind,
            executable: header.executable,
            content,
        });
        pos = data_end;
    }

    if !terminated {
        return Err(malformed("missing tar end-of-archive marker"));
    }

    let archive = Archive { entries };
    validate_archive_structure(&archive)?;
    Ok(archive)
}

struct RawHeader {
    kind: EntryKind,
    name: String,
    size: u64,
    executable: bool,
}

fn parse_tar_header(block: &[u8]) -> Result<RawHeader> {
    let stored_sum =
        parse_octal(&block[148..156]).map_err(|_| malformed("bad tar checksum field"))?;
    let mut copy = [0u8; TAR_BLOCK];
    copy.copy_from_slice(block);
    copy[148..156].fill(b' ');
    let sum: u64 = copy.iter().map(|&byte| u64::from(byte)).sum();
    if sum != stored_sum {
        return Err(malformed("tar header checksum mismatch"));
    }
    if block[345..500].iter().any(|&byte| byte != 0) {
        return Err(malformed("tar prefix field is not supported"));
    }
    let kind = match block[156] {
        b'0' | 0 => EntryKind::File,
        b'5' => EntryKind::Directory,
        b'1' | b'2' | b'3' | b'4' | b'6' | b'7' | b'x' | b'g' | b'L' | b'K' => {
            return Err(malformed("unsupported tar entry type"));
        }
        _ => return Err(malformed("unknown tar entry type")),
    };
    let mode = parse_octal(&block[100..108]).map_err(|_| malformed("bad tar mode field"))?;
    let size = parse_octal(&block[124..136]).map_err(|_| malformed("bad tar size field"))?;
    if kind == EntryKind::Directory && size != 0 {
        return Err(malformed("directory entry declares a nonzero size"));
    }
    let name_bytes = &block[..100];
    // The full field goes to the name validator: it rejects embedded NUL
    // bytes and nonzero bytes after the NUL terminator as unsafe.
    let name = canonical_archive_name(name_bytes)
        .ok_or_else(|| coded(ExitCode::UnsafePath, "unsafe archive entry name"))?;
    Ok(RawHeader {
        kind,
        name,
        size,
        executable: kind == EntryKind::File && mode & 0o111 != 0,
    })
}

fn parse_octal(field: &[u8]) -> std::result::Result<u64, ()> {
    let mut value = 0u64;
    for &byte in field {
        match byte {
            b'0'..=b'7' => value = value * 8 + u64::from(byte - b'0'),
            0 | b' ' => break,
            _ => return Err(()),
        }
    }
    Ok(value)
}

/// Post-parse structure checks: unique names and no file-prefix
/// collisions. The resource limits were already enforced while parsing.
///
/// The checks are the linear-time equivalents of the pure predicates in
/// `crate::archive_valid` (which stay quadratic and mirror the Lean
/// model): paths are keyed by their `/`-joined form, and a file collides
/// when it is a strict ancestor of any entry or when any of its own
/// ancestors is a file.
fn validate_archive_structure(archive: &Archive) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    let mut files = std::collections::HashSet::new();
    let mut ancestors = std::collections::HashSet::new();
    let mut keyed: Vec<(String, EntryKind)> = Vec::with_capacity(archive.entries.len());
    let mut total_content = 0u64;

    for entry in &archive.entries {
        let mut key = String::new();
        for (index, component) in entry.path.components().enumerate() {
            if index > 0 {
                key.push('/');
            }
            key.push_str(&component.as_os_str().to_string_lossy());
        }
        if !seen.insert(key.clone()) {
            return Err(malformed("duplicate archive entry name"));
        }
        // Every strict ancestor prefix of this entry. A file whose path
        // appears here has a descendant entry, which is a collision.
        let mut prefix = String::new();
        for component in key.split('/') {
            if prefix == key {
                break;
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            if prefix != key {
                ancestors.insert(prefix.clone());
            }
        }
        if entry.kind == EntryKind::File {
            files.insert(key.clone());
        }
        keyed.push((key, entry.kind));
        total_content += entry.content.len() as u64;
    }

    for (key, kind) in &keyed {
        if *kind != EntryKind::File {
            continue;
        }
        if ancestors.contains(key) {
            return Err(malformed("archive entry is a path prefix of another entry"));
        }
        let mut prefix = String::new();
        for component in key.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            if prefix == *key {
                break;
            }
            if files.contains(&prefix) {
                return Err(malformed("archive entry is a path prefix of another entry"));
            }
        }
    }

    if archive.entries.len() > MAX_ARCHIVE_ENTRIES || total_content > MAX_ARCHIVE_BYTES {
        return Err(resource_refusal("archive exceeds the resource limits"));
    }
    Ok(())
}

/// Writes every archive entry beneath `staging`.
///
/// The staging directory is expected to be fresh. Every entry is written
/// through an explicit containment check, so a path can never escape the
/// staging root even if a component collides with a symlink planted
/// before extraction.
pub fn stage_archive(archive: &Archive, staging: &Path) -> Result<()> {
    fs::create_dir_all(staging)
        .with_context(|| format!("Failed to create staging directory: {}", staging.display()))?;
    let canonical_staging = fs::canonicalize(staging).with_context(|| {
        format!(
            "Failed to canonicalise staging directory: {}",
            staging.display()
        )
    })?;

    for entry in &archive.entries {
        // Targets are built from the canonical staging root so the
        // containment check and the filesystem operations agree on one
        // root, even when the staging path itself is a symlinked prefix
        // (e.g. /var -> /private/var on macOS).
        let target = canonical_staging.join(&entry.path);
        ensure_contained(&canonical_staging, &target)?;
        match entry.kind {
            EntryKind::Directory => {
                fs::create_dir_all(&target).with_context(|| {
                    format!("Failed to create staged directory: {}", target.display())
                })?;
                set_mode(&target, 0o755)?;
            }
            EntryKind::File => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("Failed to create staged parent: {}", parent.display())
                    })?;
                }
                if let Ok(metadata) = fs::symlink_metadata(&target) {
                    if metadata.file_type().is_symlink() {
                        bail!("staged path is a symlink: {}", target.display());
                    }
                    if !metadata.is_file() {
                        bail!("staged path is not a regular file: {}", target.display());
                    }
                }
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .with_context(|| {
                        format!("Failed to create staged file: {}", target.display())
                    })?;
                file.write_all(&entry.content).with_context(|| {
                    format!("Failed to write staged file: {}", target.display())
                })?;
                drop(file);
                set_mode(&target, entry.mode())?;
            }
            EntryKind::Symlink | EntryKind::Special => {
                bail!("archive contains a rejected entry kind")
            }
        }
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("Failed to set permissions on: {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// Defence in depth: the candidate path must stay lexically beneath the
/// canonical staging root with only normal components, and no existing
/// component may be a symlink.
fn ensure_contained(canonical_root: &Path, candidate: &Path) -> Result<()> {
    // The leading root (and, on Windows, the drive prefix) is a
    // structural part of the absolute canonical path, not an entry
    // component. Everything else under the root must be a normal
    // component; `.`/`..` or any other form is rejected.
    for component in candidate.components() {
        match component {
            Component::Normal(_) | Component::RootDir | Component::Prefix(_) => {}
            _ => {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "archive entry escapes the staging root: {}",
                        candidate.display()
                    ),
                ))
            }
        }
    }
    if !candidate.starts_with(canonical_root) {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "archive entry escapes the staging root: {}",
                candidate.display()
            ),
        ));
    }
    let mut current = PathBuf::from(canonical_root);
    for component in candidate
        .strip_prefix(canonical_root)
        .unwrap_or(candidate)
        .components()
    {
        current.push(component.as_os_str());
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!("archive entry traverses a symlink: {}", current.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Stages extraction beneath a fresh sibling directory and publishes it
/// with one same-volume rename.
///
/// Guards: the destination's parent must exist and the destination must
/// not already exist (exit 71). On any staging or rename failure the
/// staging directory is removed and the destination is left untouched.
pub fn extract_staged(archive: &Archive, destination: &Path) -> Result<()> {
    let staging = fresh_staging_path(destination);
    extract_staged_with_staging(archive, destination, &staging)
}

/// The shared staging-and-publish flow with an explicit staging path
/// (the public entry point picks a fresh one; unit tests pin it to force
/// mid-write and rename failures).
fn extract_staged_with_staging(
    archive: &Archive,
    destination: &Path,
    staging: &Path,
) -> Result<()> {
    let parent = destination.parent().ok_or_else(|| {
        coded(
            ExitCode::UnsafePath,
            "destination has no parent directory".to_string(),
        )
    })?;
    if !parent.is_dir() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!("destination parent does not exist: {}", parent.display()),
        ));
    }
    if let Ok(metadata) = fs::symlink_metadata(destination) {
        let _ = metadata;
        return Err(coded(
            ExitCode::UnsafePath,
            format!("destination already exists: {}", destination.display()),
        ));
    }

    if let Err(err) = stage_archive(archive, staging) {
        let _ = fs::remove_dir_all(staging);
        return Err(err);
    }
    if let Err(err) = fs::rename(staging, destination) {
        let _ = fs::remove_dir_all(staging);
        return Err(err).with_context(|| {
            format!(
                "Failed to publish staged extraction at: {}",
                destination.display()
            )
        });
    }
    Ok(())
}

/// A fresh sibling directory name for a destination. The counter keeps
/// repeated attempts in one process apart; the pid separates processes.
fn fresh_staging_path(destination: &Path) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let parent = destination.parent().expect("destination has a parent");
    let name = destination
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let nth = COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{name}.veil-staging-{}-{nth}", std::process::id()))
}

/// Refuses when the current tree contains a regular file that is not in
/// the packed file set (a file that appeared after packing). Used after
/// shredding so a leftover never silently claims the tree is gone.
pub fn verify_no_unpacked_remainder(root: &Path, packed_files: &[PathBuf]) -> Result<()> {
    let mut current = Vec::new();
    visit_files(root, Path::new(""), &mut current)?;
    for path in &current {
        if !packed_files.contains(path) {
            bail!(
                "directory contains files that were not packed: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn visit_files(root: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let dir = fs::read_dir(root.join(relative)).with_context(|| {
        format!(
            "Failed to read directory: {}",
            root.join(relative).display()
        )
    })?;
    for child in dir {
        let child = child?;
        let child_relative = relative.join(child.file_name());
        let metadata = fs::symlink_metadata(root.join(&child_relative)).with_context(|| {
            format!(
                "Failed to stat tree entry: {}",
                root.join(&child_relative).display()
            )
        })?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!("directory contains a symlink: {}", child_relative.display()),
            ));
        }
        if file_type.is_dir() {
            visit_files(root, &child_relative, out)?;
        } else if file_type.is_file() {
            out.push(child_relative);
        } else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "directory contains a non-regular file: {}",
                    child_relative.display()
                ),
            ));
        }
    }
    Ok(())
}

fn resource_refusal(message: impl Into<String>) -> anyhow::Error {
    coded(ExitCode::Refused, message)
}

fn malformed(message: impl Into<String>) -> anyhow::Error {
    coded(ExitCode::InvalidDirectoryArchive, message)
}

#[cfg(unix)]
fn permissions_have_exec_bit(permissions: fs::Permissions) -> bool {
    use std::os::unix::fs::PermissionsExt;
    permissions.mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn permissions_have_exec_bit(_permissions: fs::Permissions) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_name_for_pack_uses_forward_slashes_for_native_separators() {
        let path = Path::new("sub").join("config.yml");
        assert_eq!(
            archive_name_for_pack(&path).unwrap(),
            "sub/config.yml".to_owned()
        );
    }

    #[cfg(unix)]
    #[test]
    fn archive_name_for_pack_rejects_literal_backslash() {
        let path = Path::new("sub").join(r"config\settings.yml");
        assert!(archive_name_for_pack(&path).is_err());
    }

    #[test]
    fn canonical_name_rejects_unsafe_forms() {
        assert_eq!(canonical_archive_name(b""), None);
        assert_eq!(canonical_archive_name(b"/abs"), None);
        assert_eq!(canonical_archive_name(b"//unc"), None);
        assert_eq!(canonical_archive_name(b"C:drive"), None);
        assert_eq!(canonical_archive_name(b"a\\b"), None);
        assert_eq!(canonical_archive_name(b"a//b"), None);
        assert_eq!(canonical_archive_name(b"./a"), None);
        assert_eq!(canonical_archive_name(b"a/./b"), None);
        assert_eq!(canonical_archive_name(b"a/../b"), None);
        assert_eq!(canonical_archive_name(b"a/.."), None);
        assert_eq!(canonical_archive_name(b"a\0b"), None);
        assert_eq!(canonical_archive_name(b"a"), Some("a".to_owned()));
        assert_eq!(canonical_archive_name(b"a/"), Some("a".to_owned()));
        assert_eq!(
            canonical_archive_name(b"sub/a.txt"),
            Some("sub/a.txt".to_owned())
        );
    }

    fn sample_archive() -> Archive {
        let mut tar = Vec::new();
        push_tar_header(&mut tar, "a", b'0', 3, 0o644);
        tar.extend_from_slice(b"one");
        tar.resize(tar.len() + 509, 0);
        push_tar_header(&mut tar, "z", b'5', 0, 0o755);
        tar.extend_from_slice(&[0u8; 1024]);
        parse_tar(&tar).unwrap()
    }

    #[test]
    fn mid_write_failure_removes_the_staging_directory() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("tree");
        let staging = root.path().join("tree.veil-staging-pinned");

        // A regular file where the archive's directory entry expects a
        // directory: staging writes fail after the earlier file entry
        // was already written.
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("z"), b"plant").unwrap();
        let archive = sample_archive();

        let err = extract_staged_with_staging(&archive, &destination, &staging).unwrap_err();
        assert!(!staging.exists(), "staging must be cleaned up on failure");
        assert!(!destination.exists(), "destination must stay untouched");
        let _ = err;
    }

    #[test]
    fn failed_staging_creation_cleans_up_and_leaves_destination() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("tree");
        let staging = root.path().join("tree.veil-staging-pinned");
        fs::write(&staging, b"plant").unwrap();

        let archive = sample_archive();
        let err = extract_staged_with_staging(&archive, &destination, &staging).unwrap_err();
        assert!(!destination.exists());
        assert_eq!(fs::read(&staging).unwrap(), b"plant");
        let _ = err;
    }
}
