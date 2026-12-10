//! Integration tests for the deterministic tar.gz directory archive core
//! (`src/directory_archive.rs`). The format, path rules, resource limits,
//! exit codes, and extraction guarantees are specified in
//! `docs/src/design.md` ("Tracked manifest and directory archives").

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use git_veil::{
    exit_code_of, extract_staged, pack_directory, parse_directory_archive,
    verify_no_unpacked_remainder, walk_tracked_directory, Archive, EntryKind, MAX_ARCHIVE_BYTES,
    MAX_ARCHIVE_ENTRIES,
};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn gzip(bytes: &[u8]) -> Vec<u8> {
    // Fast compression keeps the large matrix cases (a 100,001-entry tar)
    // quick; the archive parser accepts any valid gzip stream.
    let mut encoder = GzBuilder::new().write(Vec::new(), Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// Builds a gzip member whose deflate payload is a chain of stored
/// (uncompressed) blocks totalling `target_bytes`. It inflates to
/// exactly `target_bytes`, so a 320 MiB bomb exceeds the decompression
/// budget without paying for compressing hundreds of MiB.
fn bomb_gzip(target_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + target_bytes + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    let mut remaining = target_bytes;
    while remaining > 0 {
        let len = remaining.min(65_535);
        // Stored block header: BTYPE=00, BFINAL set on the last block.
        out.push(if len == remaining { 1 } else { 0 });
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.extend_from_slice(&(!(len as u16)).to_le_bytes());
        out.resize(out.len() + len, 0);
        remaining -= len;
    }
    // Trailer: CRC-32 and ISIZE. The budget refusal fires before the CRC
    // comparison, so the stub CRC is never consulted; ISIZE is exact.
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&(target_bytes as u32).to_le_bytes());
    out
}

/// A raw test tar entry: name bytes, type flag, declared size, data, mode.
type TarEntry = (Vec<u8>, u8, usize, Vec<u8>, u32);

/// Builds a raw ustar stream (correct checksums, two terminator blocks)
/// with full control over names, type flags, declared sizes, and modes.
fn build_tar_with_modes(entries: &[TarEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, kind, size, data, mode) in entries {
        let mut header = [0u8; 512];
        assert!(name.len() <= 124, "test tar name too long");
        header[..name.len()].copy_from_slice(name);
        let mode = format!("{:07o}\0", mode);
        let size_field = format!("{:011o}\0", size);
        header[100..108].copy_from_slice(mode.as_bytes());
        header[124..136].copy_from_slice(size_field.as_bytes());
        header[148..156].fill(b' ');
        header[156] = *kind;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        let checksum = format!("{:06o}\0 ", sum);
        header[148..156].copy_from_slice(checksum.as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let padding = (512 - size % 512) % 512;
        out.resize(out.len() + padding, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

/// Builds a raw ustar stream with default modes: directories 0755,
/// files 0644.
fn build_tar(entries: &[(Vec<u8>, u8, usize, Vec<u8>)]) -> Vec<u8> {
    let with_modes: Vec<TarEntry> = entries
        .iter()
        .map(|(name, kind, size, data)| {
            let mode = if *kind == b'5' { 0o755 } else { 0o644 };
            (name.clone(), *kind, *size, data.clone(), mode)
        })
        .collect();
    build_tar_with_modes(&with_modes)
}

fn entry(name: &str) -> (Vec<u8>, u8, usize, Vec<u8>) {
    (name.as_bytes().to_vec(), b'0', 0, Vec::new())
}

fn dir_entry(name: &str) -> (Vec<u8>, u8, usize, Vec<u8>) {
    (name.as_bytes().to_vec(), b'5', 0, Vec::new())
}

fn file_entry(name: &str, data: &[u8]) -> (Vec<u8>, u8, usize, Vec<u8>) {
    (name.as_bytes().to_vec(), b'0', data.len(), data.to_vec())
}

fn assert_exit(result: &anyhow::Result<Archive>, code: u8) {
    let err = result.as_ref().expect_err("expected an archive error");
    assert_eq!(
        exit_code_of(err),
        i32::from(code),
        "unexpected exit code for: {err:#}"
    );
}

fn write_tree(root: &Path, files: &[(&str, &[u8])], executable: &[&str]) {
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
    }
    for relative in executable {
        let path = root.join(relative);
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o755);
        }
        fs::set_permissions(path, permissions).unwrap();
    }
}

/// Sorts relative paths bytewise, using archive separators on every platform.
fn sorted_paths(paths: &[PathBuf]) -> Vec<String> {
    let mut strings: Vec<String> = paths
        .iter()
        .map(|path| {
            path.components()
                .map(|component| component.as_os_str().to_str().unwrap())
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    strings.sort();
    strings
}

#[test]
fn empty_directory_packs_and_parses_to_zero_entries() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join("tree");
    fs::create_dir(&tree).unwrap();

    let packed = pack_directory(&tree).unwrap();
    let archive = parse_directory_archive(&packed).unwrap();
    assert!(archive.is_empty());
    assert_eq!(archive.len(), 0);
    assert_eq!(packed, pack_directory(&tree).unwrap());
}

#[test]
fn gzip_header_is_fixed_zero_mtime_unknown_os_no_extra_fields() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("a.txt"), b"hello").unwrap();

    let packed = pack_directory(&tree).unwrap();
    // RFC 1952 fixed header: magic, CM=8, FLG=0, MTIME=0, XFL, OS=255.
    assert_eq!(&packed[0..2], &[0x1f, 0x8b]);
    assert_eq!(packed[2], 8);
    assert_eq!(packed[3], 0, "no FEXTRA/FNAME/FCOMMENT/FHCRC");
    assert_eq!(&packed[4..8], &[0, 0, 0, 0], "mtime must be zero");
    assert_eq!(packed[9], 255, "OS byte must be unknown");
}

#[test]
fn pack_is_deterministic_across_creation_order_metadata_and_umask() {
    let root = tempfile::tempdir().unwrap();
    let files = [
        ("plain.txt", &b"alpha"[..]),
        ("sub/inner.txt", &b"beta"[..]),
        ("sub/deep/leaf.txt", &b"gamma"[..]),
        ("sub/run.sh", &b"#!/bin/sh\n"[..]),
    ];
    let executable = ["sub/run.sh"];

    // Tree A: b before a, more recent mtime, 0644/0755 modes.
    let tree_a = root.path().join("a");
    fs::create_dir(&tree_a).unwrap();
    write_tree(&tree_a, &files, &executable);
    // Reverse creation order and shift mtimes.
    let path_a = tree_a.join("sub/inner.txt");
    fs::write(&path_a, b"beta").unwrap();
    let path_plain = tree_a.join("plain.txt");
    fs::write(&path_plain, b"alpha").unwrap();
    #[cfg(unix)]
    {
        let status = std::process::Command::new("touch")
            .arg("-t")
            .arg("202401010000")
            .arg(&path_plain)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let packed_a = pack_directory(&tree_a).unwrap();

    // Tree B: same content, creation order reversed, older mtime, and
    // restrictive modes produced under a restrictive umask.
    let tree_b = root.path().join("b");
    fs::create_dir(&tree_b).unwrap();
    let sh = std::process::Command::new("sh")
        .arg("-c")
        .arg(
            "umask 077 && mkdir -p \"$1/sub/deep\" && printf alpha > \"$1/plain.txt\" \
             && printf beta > \"$1/sub/inner.txt\" && printf gamma > \"$1/sub/deep/leaf.txt\" \
             && printf '#!/bin/sh\n' > \"$1/sub/run.sh\" \
             && chmod 600 \"$1/plain.txt\" \"$1/sub/inner.txt\" \"$1/sub/deep/leaf.txt\" \
                \"$1/sub/run.sh\" \
             && chmod 500 \"$1/sub\" && touch -t 199901010000 \"$1/plain.txt\"",
        )
        .arg("sh")
        .arg(&tree_b)
        .status()
        .unwrap();
    assert!(sh.success());
    let status = std::process::Command::new("chmod")
        .arg("+x")
        .arg(tree_b.join("sub/run.sh"))
        .status()
        .unwrap();
    assert!(status.success());

    let packed_b = pack_directory(&tree_b).unwrap();
    assert_eq!(packed_a, packed_b, "trees must pack to identical bytes");
    assert_eq!(packed_a, pack_directory(&tree_a).unwrap());
}

#[test]
fn nested_directory_entries_use_forward_slashes() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join("tree");
    fs::create_dir_all(tree.join("sub/deep")).unwrap();
    fs::write(tree.join("sub").join("config.yml"), b"key: value").unwrap();
    fs::write(tree.join("sub/deep").join("data.txt"), b"payload").unwrap();

    let packed = pack_directory(&tree).unwrap();

    // Check the wire format directly: PathBuf display uses native separators.
    let mut tar = Vec::new();
    GzDecoder::new(&packed[..]).read_to_end(&mut tar).unwrap();
    let names: Vec<&str> = tar
        .as_chunks::<512>()
        .0
        .iter()
        .filter(|header| &header[257..263] == b"ustar\0")
        .map(|header| {
            let end = header[..100].iter().position(|&byte| byte == 0).unwrap();
            std::str::from_utf8(&header[..end]).unwrap()
        })
        .collect();
    assert_eq!(
        names,
        vec!["sub", "sub/config.yml", "sub/deep", "sub/deep/data.txt"]
    );

    let archive = parse_directory_archive(&packed).unwrap();
    let paths: Vec<Vec<&str>> = archive
        .entries
        .iter()
        .map(|entry| {
            entry
                .path
                .components()
                .map(|component| component.as_os_str().to_str().unwrap())
                .collect()
        })
        .collect();
    assert_eq!(
        paths,
        vec![
            vec!["sub"],
            vec!["sub", "config.yml"],
            vec!["sub", "deep"],
            vec!["sub", "deep", "data.txt"],
        ]
    );
}

#[test]
fn modes_are_normalized_and_empty_directories_are_preserved() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::create_dir(tree.join("d")).unwrap(); // empty directory
    fs::create_dir(tree.join("e")).unwrap();
    fs::write(tree.join("plain.txt"), b"plain").unwrap();
    fs::write(tree.join("e/run.sh"), b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        let status = std::process::Command::new("chmod")
            .arg("+x")
            .arg(tree.join("e/run.sh"))
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(unix)]
    let run_sh_mode = (true, 0o755);
    #[cfg(not(unix))]
    let run_sh_mode = (false, 0o644);

    let archive = parse_directory_archive(&pack_directory(&tree).unwrap()).unwrap();
    let summary: Vec<(String, EntryKind, bool, u32)> = archive
        .entries
        .iter()
        .map(|entry| {
            (
                entry.path.to_string_lossy().into_owned(),
                entry.kind,
                entry.executable,
                entry.mode(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("d".to_owned(), EntryKind::Directory, false, 0o755),
            ("e".to_owned(), EntryKind::Directory, false, 0o755),
            (
                "e/run.sh".to_owned(),
                EntryKind::File,
                run_sh_mode.0,
                run_sh_mode.1
            ),
            ("plain.txt".to_owned(), EntryKind::File, false, 0o644),
        ]
    );
}

#[test]
fn unsafe_names_are_refused_with_exit_71() {
    let unsafe_names: Vec<(&str, Vec<u8>)> = vec![
        ("absolute", b"/etc/passwd".to_vec()),
        ("unc", b"//server/share".to_vec()),
        ("drive", b"C:windows".to_vec()),
        ("backslash", b"a\\b".to_vec()),
        ("empty-component", b"a//b".to_vec()),
        ("dot-component", b"a/./b".to_vec()),
        ("dotdot-component", b"a/../b".to_vec()),
        ("trailing-dotdot", b"a/..".to_vec()),
        ("empty", Vec::new()),
        ("nul", b"a\0b".to_vec()),
        // Bytes after the NUL terminator (or an embedded NUL) are unsafe:
        // a name field must be NUL-terminated and zero-filled.
        ("garbage-after-terminator", b"a\0X".to_vec()),
        ("non-utf8", vec![0xff, 0xfe]),
    ];
    for (label, name) in unsafe_names {
        let tar = build_tar(&[(name, b'0', 0, Vec::new())]);
        let result = parse_directory_archive(&gzip(&tar));
        assert_exit(&result, 71);
        let _ = label;
    }
}

#[test]
fn malformed_archives_are_refused_with_exit_74() {
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();

    // gzip-level corruption.
    cases.push(("not gzip".into(), b"hello world".to_vec()));
    cases.push(("truncated gzip".into(), b"\x1f\x8b\x08".to_vec()));
    cases.push(("bad magic".into(), b"\x00\x00\x08\x00".to_vec()));
    {
        let mut reserved = gzip(&build_tar(&[entry("a")]));
        reserved[3] = 0x01; // reserved FLG bit
        cases.push(("reserved gzip flag".into(), reserved));
    }
    {
        let mut truncated = gzip(&build_tar(&[file_entry("a", b"data")]));
        truncated.truncate(truncated.len() - 9); // cut into the deflate payload
        cases.push(("truncated deflate".into(), truncated));
    }
    {
        let mut bad_crc = gzip(&build_tar(&[entry("a")]));
        let len = bad_crc.len();
        bad_crc[len - 8] ^= 0xff; // corrupt the CRC-32 trailer byte
        cases.push(("bad gzip crc".into(), bad_crc));
    }
    {
        let mut junk = gzip(&build_tar(&[entry("a")]));
        junk.extend_from_slice(b"trailing junk");
        cases.push(("trailing junk after gzip".into(), junk));
    }

    // Tar-level corruption.
    {
        let mut tar = build_tar(&[entry("a")]);
        tar[101] ^= 0x01; // break the mode field after checksumming
        cases.push(("bad tar checksum".into(), gzip(&tar)));
    }
    for (label, kind) in [
        ("unknown typeflag", b'Z'),
        ("symlink", b'2'),
        ("hardlink", b'1'),
        ("char device", b'3'),
        ("block device", b'4'),
        ("fifo", b'6'),
        ("contiguous", b'7'),
        ("pax header", b'x'),
        ("pax global", b'g'),
        ("gnu longname", b'L'),
        ("gnu longlink", b'K'),
    ] {
        let tar = build_tar(&[(b"a".to_vec(), kind, 0, Vec::new())]);
        cases.push((format!("tar {label}"), gzip(&tar)));
    }
    {
        let mut tar = build_tar(&[entry("a")]);
        tar[345] = b'x'; // non-empty prefix field
        cases.push(("tar prefix field".into(), gzip(&tar)));
    }
    {
        let tar = build_tar(&[(b"a".to_vec(), b'5', 1, vec![0])]); // dir with nonzero size
        cases.push(("dir with nonzero size".into(), gzip(&tar)));
    }
    {
        // Declared size spans more blocks than the stream provides.
        let mut tar = build_tar(&[(b"a".to_vec(), b'0', 2000, Vec::new())]);
        tar.drain(512..1024); // drop the payload block
        cases.push(("truncated data".into(), gzip(&tar)));
    }
    {
        let mut tar = build_tar(&[entry("a")]);
        tar.truncate(512); // missing the two terminator blocks, half block
        cases.push(("missing terminator".into(), gzip(&tar)));
    }
    {
        let mut tar = build_tar(&[entry("a")]);
        tar.truncate(512 + 256); // non-multiple-of-512 tail
        cases.push(("half block tail".into(), gzip(&tar)));
    }
    {
        let mut tar = build_tar(&[entry("a")]);
        tar.extend_from_slice(&[0u8; 512]); // third zero block
        cases.push(("extra terminator block".into(), gzip(&tar)));
    }
    {
        let mut tar = build_tar(&[entry("a")]);
        tar.extend_from_slice(&[1u8; 512]); // garbage after the terminator
        cases.push(("garbage after terminator".into(), gzip(&tar)));
    }
    {
        let tar = build_tar(&[file_entry("a", b"one"), file_entry("a", b"two")]);
        cases.push(("duplicate names".into(), gzip(&tar)));
    }
    {
        let tar = build_tar(&[file_entry("a", b"x"), file_entry("a/b", b"y")]);
        cases.push(("file prefix collision".into(), gzip(&tar)));
    }
    {
        let tar = build_tar(&[file_entry("a", b"x"), dir_entry("a")]);
        cases.push(("same path file and directory".into(), gzip(&tar)));
    }

    for (label, bytes) in cases {
        let result = parse_directory_archive(&bytes);
        assert_exit(&result, 74);
        let _ = label;
    }
}

#[test]
fn resource_limits_are_enforced_before_content_reads() {
    // More than 100,000 entries: refused at the 100,001st header.
    let mut many = Vec::with_capacity(MAX_ARCHIVE_ENTRIES + 1);
    for i in 0..=MAX_ARCHIVE_ENTRIES {
        let name = format!("f{i:06}");
        many.push(entry(&name));
    }
    let tar = build_tar(&many);
    assert_exit(&parse_directory_archive(&gzip(&tar)), 70);

    // A single file declaring one byte over 256 MiB: refused from the
    // header before any content is read.
    let oversized = build_tar(&[(
        b"big".to_vec(),
        b'0',
        MAX_ARCHIVE_BYTES as usize + 1,
        Vec::new(),
    )]);
    assert_exit(&parse_directory_archive(&gzip(&oversized)), 70);

    // A decompression bomb: the bounded gunzip must cut it off.
    let bomb = bomb_gzip(320 * 1024 * 1024);
    assert_exit(&parse_directory_archive(&bomb), 70);
}

fn sample_archive() -> Archive {
    let tar = build_tar_with_modes(&[
        (b"d".to_vec(), b'5', 0, Vec::new(), 0o755),
        (b"plain.txt".to_vec(), b'0', 5, b"plain".to_vec(), 0o644),
        (
            b"d/run.sh".to_vec(),
            b'0',
            10,
            b"#!/bin/sh\n".to_vec(),
            0o755,
        ),
    ]);
    parse_directory_archive(&gzip(&tar)).unwrap()
}

fn staging_remnants(parent: &Path, name: &str) -> Vec<PathBuf> {
    fs::read_dir(parent)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&format!(".{name}.veil-staging-")))
        })
        .collect()
}

#[test]
fn extraction_stages_then_publishes_with_one_rename() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("tree");
    let archive = sample_archive();

    extract_staged(&archive, &destination).unwrap();

    assert!(destination.is_dir());
    assert!(destination.join("d").is_dir());
    assert_eq!(fs::read(destination.join("plain.txt")).unwrap(), b"plain");
    assert_eq!(
        fs::read(destination.join("d/run.sh")).unwrap(),
        b"#!/bin/sh\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(destination.join("plain.txt")).unwrap().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(destination.join("d/run.sh")).unwrap().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(destination.join("d")).unwrap().mode() & 0o777,
            0o755
        );
    }
    assert!(
        staging_remnants(root.path(), "tree").is_empty(),
        "no staging directory may remain after publication"
    );
}

#[test]
fn extraction_refuses_existing_destination_and_missing_parent() {
    let root = tempfile::tempdir().unwrap();
    let archive = sample_archive();

    let destination = root.path().join("tree");
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("marker"), b"keep").unwrap();
    let err = extract_staged(&archive, &destination).unwrap_err();
    assert_eq!(exit_code_of(&err), 71);
    assert_eq!(fs::read(destination.join("marker")).unwrap(), b"keep");
    assert!(staging_remnants(root.path(), "tree").is_empty());

    let missing_parent = root.path().join("absent").join("tree");
    let err = extract_staged(&archive, &missing_parent).unwrap_err();
    assert_eq!(exit_code_of(&err), 71);
    assert!(staging_remnants(root.path(), "tree").is_empty());
}

#[test]
fn extraction_contents_are_contained_under_the_destination() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("deep");
    let tar = build_tar(&[
        dir_entry("a"),
        dir_entry("a/b"),
        file_entry("a/b/c.txt", b"deep"),
        file_entry("z.txt", b"leaf"),
    ]);
    let archive = parse_directory_archive(&gzip(&tar)).unwrap();
    extract_staged(&archive, &destination).unwrap();

    assert_eq!(fs::read(destination.join("a/b/c.txt")).unwrap(), b"deep");
    assert_eq!(fs::read(destination.join("z.txt")).unwrap(), b"leaf");
    // Nothing escapes the destination: the parent holds only the
    // destination itself (and nothing else).
    let siblings: Vec<String> = fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(siblings, vec!["deep".to_owned()]);
}

#[test]
fn walk_shred_set_matches_archive_and_refuses_leftovers() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join("tree");
    fs::create_dir(&tree).unwrap();
    write_tree(
        &tree,
        &[
            ("a.txt", &b"a"[..]),
            ("sub/b.txt", &b"b"[..]),
            ("sub/deep/c.txt", &b"c"[..]),
        ],
        &[],
    );

    let walked = walk_tracked_directory(&tree).unwrap();
    let walked_files: Vec<PathBuf> = walked
        .iter()
        .filter(|entry| entry.kind == EntryKind::File)
        .map(|entry| entry.path.clone())
        .collect();

    let archive = parse_directory_archive(&pack_directory(&tree).unwrap()).unwrap();
    assert_eq!(
        sorted_paths(&archive.file_paths()),
        sorted_paths(&walked_files),
        "the packed file set must be exactly the walked file set"
    );

    // A file that appears after packing is an unknown leftover.
    fs::write(tree.join("late.txt"), b"late").unwrap();
    let err = verify_no_unpacked_remainder(&tree, &walked_files).unwrap_err();
    assert!(err.to_string().contains("late.txt"));

    // Deleting exactly the packed set still leaves the leftover: the
    // tree is not gone, and the check refuses to claim otherwise.
    for path in &walked_files {
        fs::remove_file(tree.join(path)).unwrap();
    }
    let err = verify_no_unpacked_remainder(&tree, &walked_files).unwrap_err();
    assert!(err.to_string().contains("late.txt"));

    // With the leftover accounted for, the tree is fully packed.
    let mut now = walked_files.clone();
    now.push(PathBuf::from("late.txt"));
    verify_no_unpacked_remainder(&tree, &now).unwrap();
}
