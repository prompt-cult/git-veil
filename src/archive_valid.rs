//! Pure name and archive validators for directory secrets.
//!
//! This module mirrors the Lean 4 model
//! `formal/GitVeil/DirectoryArchive.lean` definition for definition:
//! `EntryKind` ↔ `EntryKind`, `safeComponent` ↔ `safe_component`,
//! `safePath` ↔ `safe_path`, `isPrefix` ↔ `is_prefix`,
//! `uniqueManifestPaths`/`noManifestOverlap` ↔ `unique_paths`/
//! `no_manifest_overlap`, `withinResourceLimits` ↔ `within_resource_limits`,
//! `uniqueArchivePaths` ↔ `unique_archive_paths`,
//! `fileCollisionWith`/`noFilePrefixCollisions` ↔ `file_collision_with`/
//! `no_file_prefix_collisions`, `validArchiveEntry` ↔ `valid_archive_entry`,
//! `validArchive` ↔ `valid_archive`.
//!
//! The module contains no IO and no crate-root imports so that
//! `tests/lean_archive_correspondence.rs` can include it directly and
//! compare every predicate with freshly evaluated Lean output. The real
//! archive code in `crate::directory_archive` builds on these predicates.
//!
//! Several predicates exist only as Lean mirrors and are consumed by the
//! correspondence test rather than by this crate's own code path.

#![allow(dead_code)]

/// An archive entry kind. Mirrors the Lean `EntryKind` inductive: the
/// two accepted kinds plus the two rejected kinds the model can represent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file entry.
    File,
    /// A directory entry.
    Directory,
    /// A symbolic link entry (rejected).
    Symlink,
    /// A special file entry: device, fifo, or socket (rejected).
    Special,
}

/// A model entry used by the pure validators. Mirrors the Lean
/// `ArchiveEntry` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntryModel {
    /// The entry path as a component list.
    pub path: Vec<String>,
    /// The entry kind.
    pub kind: EntryKind,
    /// Whether the file has any executable bit set.
    pub executable: bool,
    /// Uncompressed content bytes (unused by the pure validators).
    pub size: u64,
}

/// Maximum number of entries in one archive. Lean: `maxArchiveEntries`.
pub const MAX_ARCHIVE_ENTRIES: usize = 100_000;

/// Maximum uncompressed file content bytes in one archive, 256 MiB.
/// Lean: `maxArchiveBytes`.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// A component is safe when it is non-empty and not `.` or `..`.
/// Lean: `safeComponent`.
pub fn safe_component(component: &str) -> bool {
    !component.is_empty() && component != "." && component != ".."
}

/// A path (component list) is safe when every component is safe.
/// Lean: `safePath`.
pub fn safe_path(path: &[String]) -> bool {
    path.iter().all(|component| safe_component(component))
}

/// Lexical prefix on component lists, used for both overlap and
/// containment statements. Lean: `isPrefix`.
pub fn is_prefix(pre: &[String], path: &[String]) -> bool {
    match (pre.first(), path.first()) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(a), Some(b)) => a == b && is_prefix(&pre[1..], &path[1..]),
    }
}

/// The path is absent from the entry list. Lean: `pathAbsent`.
pub fn path_absent(path: &[String], entries: &[ArchiveEntryModel]) -> bool {
    entries.iter().all(|entry| entry.path.as_slice() != path)
}

/// No two entries share a path. Lean: `uniqueManifestPaths`.
pub fn unique_paths(entries: &[ArchiveEntryModel]) -> bool {
    entries
        .iter()
        .enumerate()
        .all(|(index, entry)| path_absent(&entry.path, &entries[index + 1..]))
}

/// The path does not overlap any entry: neither is a prefix of the other.
/// Lean: `noOverlapWith`.
pub fn no_overlap_with(path: &[String], entries: &[ArchiveEntryModel]) -> bool {
    entries
        .iter()
        .all(|entry| !is_prefix(path, &entry.path) && !is_prefix(&entry.path, path))
}

/// No two manifest entries overlap as ancestor/descendant. Lean:
/// `noManifestOverlap`.
pub fn no_manifest_overlap(entries: &[ArchiveEntryModel]) -> bool {
    entries
        .iter()
        .enumerate()
        .all(|(index, entry)| no_overlap_with(&entry.path, &entries[index + 1..]))
}

/// A manifest is valid when paths are unique and non-overlapping. Lean:
/// `validManifest`.
pub fn valid_manifest(entries: &[ArchiveEntryModel]) -> bool {
    unique_paths(entries) && no_manifest_overlap(entries)
}

/// One normalized archive entry is valid when its path is safe and its
/// kind is a file or a directory. Lean: `validArchiveEntry`.
pub fn valid_archive_entry(entry: &ArchiveEntryModel) -> bool {
    safe_path(&entry.path) && matches!(entry.kind, EntryKind::File | EntryKind::Directory)
}

/// Total uncompressed content bytes. Lean: `totalUncompressedSize`.
pub fn total_uncompressed_size(entries: &[ArchiveEntryModel]) -> u64 {
    entries.iter().map(|entry| entry.size).sum()
}

/// The entry count and total content size stay within the resource
/// limits. Lean: `withinResourceLimits`.
pub fn within_resource_limits(entries: &[ArchiveEntryModel]) -> bool {
    entries.len() <= MAX_ARCHIVE_ENTRIES && total_uncompressed_size(entries) <= MAX_ARCHIVE_BYTES
}

/// The same limit as a plain check on a length and a byte total. Lean:
/// `withinLimitsOf` (added to the model for the correspondence table).
pub fn within_archive_resource_limits(len: usize, total: u64) -> bool {
    len <= MAX_ARCHIVE_ENTRIES && total <= MAX_ARCHIVE_BYTES
}

/// The archive path is absent from the entry list. Lean:
/// `archivePathAbsent`.
pub fn archive_path_absent(path: &[String], entries: &[ArchiveEntryModel]) -> bool {
    entries.iter().all(|entry| entry.path.as_slice() != path)
}

/// No two archive entries share a path. Lean: `uniqueArchivePaths`.
pub fn unique_archive_paths(entries: &[ArchiveEntryModel]) -> bool {
    entries
        .iter()
        .enumerate()
        .all(|(index, entry)| archive_path_absent(&entry.path, &entries[index + 1..]))
}

/// A file may not be a path prefix of another entry; directory ancestors
/// are required for nested content and are not collisions. Lean:
/// `fileCollisionWith`.
pub fn file_collision_with(
    path: &[String],
    kind: EntryKind,
    entries: &[ArchiveEntryModel],
) -> bool {
    entries.iter().any(|entry| {
        entry.path.as_slice() != path
            && ((is_prefix(path, &entry.path) && kind == EntryKind::File)
                || (is_prefix(&entry.path, path) && entry.kind == EntryKind::File))
    })
}

/// No file is a path prefix of another entry. Lean:
/// `noFilePrefixCollisions`.
pub fn no_file_prefix_collisions(entries: &[ArchiveEntryModel]) -> bool {
    entries
        .iter()
        .enumerate()
        .all(|(index, entry)| !file_collision_with(&entry.path, entry.kind, &entries[index + 1..]))
}

/// An archive is valid when it stays within the resource limits, every
/// entry is valid, paths are unique, and no file is a path prefix of
/// another entry. Lean: `validArchive`.
pub fn valid_archive(entries: &[ArchiveEntryModel]) -> bool {
    within_resource_limits(entries)
        && entries.iter().all(valid_archive_entry)
        && unique_archive_paths(entries)
        && no_file_prefix_collisions(entries)
}

/// Normalizes a raw tar entry name (the bytes up to the first NUL, with
/// the rest of the field zero) into the canonical archive path, or `None`
/// when the name is unsafe or unrepresentable.
///
/// Rejects: empty and overlong names (> 100 bytes), names whose field
/// carries nonzero bytes after the NUL terminator, absolute paths,
/// Windows drive-qualified and UNC forms, backslashes, names that are
/// not valid UTF-8, empty components, and `.`/`..` components. A single
/// trailing slash (the conventional directory spelling) is stripped.
pub fn canonical_archive_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    if raw[end..].iter().any(|&byte| byte != 0) {
        return None;
    }
    let name = &raw[..end];
    if name.is_empty() || name.len() > 100 {
        return None;
    }
    if name[0] == b'/' || name.starts_with(b"//") {
        return None;
    }
    if name.len() >= 2 && name[0].is_ascii_alphabetic() && name[1] == b':' {
        return None;
    }
    if name.contains(&b'\\') {
        return None;
    }
    let s = std::str::from_utf8(name).ok()?;
    let trimmed = s.strip_suffix('/').unwrap_or(s);
    if trimmed.is_empty() || trimmed.contains("//") {
        return None;
    }
    for component in trimmed.split('/') {
        if !safe_component(component) {
            return None;
        }
    }
    Some(trimmed.to_owned())
}
