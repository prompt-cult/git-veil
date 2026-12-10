use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::exit_codes::{coded, ExitCode};
use crate::fs_atomic::write_atomic;

/// Generated RFC 8927 JTD validators for the tracked manifest shape and
/// for individual typed entries (`src/jtd_gen.rs` from schemas/, see
/// scripts/gen-jtd.sh).
use crate::jtd_gen;

/// The kind of a tracked path. A hidden path's kind lives in the manifest,
/// never in what happens to be on disk, so the kind does not change when
/// the plaintext is absent (hidden) or present (revealed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrackedKind {
    /// A regular file secret.
    File,
    /// A directory secret (tracked as one path and one sibling
    /// `<path>.secret` ciphertext).
    Directory,
}

impl TrackedKind {
    /// The lowercase JSON spelling of the kind.
    pub fn as_str(self) -> &'static str {
        match self {
            TrackedKind::File => "file",
            TrackedKind::Directory => "directory",
        }
    }
}

/// One typed entry in the tracked manifest.
///
/// A file entry serializes as the legacy plain string form (the path), so
/// old readers continue to accept file-only manifests. A directory entry
/// serializes as `{ "path": "...", "kind": "directory" }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedEntry {
    /// The repo-relative path of the tracked secret.
    pub path: PathBuf,
    /// The kind of the tracked secret.
    pub kind: TrackedKind,
}

/// The committed, unsigned tracked manifest (`.git-veil/tracked.json`).
///
/// The JSON field name stays `files` for compatibility; each element is
/// either a legacy string entry or a typed object entry. A string entry
/// and an object entry without `kind` both mean [`TrackedKind::File`].
#[derive(Debug, Clone, Default)]
pub struct TrackedFiles {
    /// The typed manifest entries, in manifest order.
    pub entries: Vec<TrackedEntry>,
}

impl Serialize for TrackedFiles {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("TrackedFiles", 1)?;
        state.serialize_field("files", &self.entries)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for TrackedFiles {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // The flexible intermediate shape: every entry is either a legacy
        // string or an object with a path and an optional kind. Missing
        // kind is the file default. JTD validation runs before this parse,
        // so a malformed object never reaches the kind default.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawEntry {
            Legacy(PathBuf),
            Typed {
                path: PathBuf,
                kind: Option<TrackedKind>,
            },
        }

        #[derive(Deserialize)]
        struct RawFiles {
            #[serde(default)]
            files: Vec<RawEntry>,
        }

        let raw = RawFiles::deserialize(deserializer)?;
        let entries = raw
            .files
            .into_iter()
            .map(|raw| match raw {
                RawEntry::Legacy(path) => TrackedEntry {
                    path,
                    kind: TrackedKind::File,
                },
                RawEntry::Typed { path, kind } => TrackedEntry {
                    path,
                    kind: kind.unwrap_or(TrackedKind::File),
                },
            })
            .collect();
        Ok(TrackedFiles { entries })
    }
}

impl Serialize for TrackedEntry {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.kind {
            TrackedKind::File => serializer.serialize_str(&self.path.to_string_lossy()),
            TrackedKind::Directory => {
                use serde::ser::SerializeStruct;
                let mut state = serializer.serialize_struct("TrackedEntry", 2)?;
                state.serialize_field("path", &self.path)?;
                state.serialize_field("kind", "directory")?;
                state.end()
            }
        }
    }
}

/// Formats RFC 8927 JTD validation errors as a readable human string. Each
/// error is an (instance path, schema path) pair.
fn jtd_errors(errors: &[(String, String)]) -> String {
    errors
        .iter()
        .map(|(instance, schema)| format!("{instance} (schema {schema})"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Validates the raw tracked manifest JSON against the generated JTD
/// validators, before any normalization happens.
///
/// - The top-level shape must be `{ "files": [...] }` (the `files` array
///   is required, unknown top-level keys are refused).
/// - Every element must be either a legacy string entry or an object with
///   a string `path` and an optional `kind` of `"file"` or `"directory"`.
///
/// The missing-kind default is applied later, as normalization after
/// validation. Path safety and the uniqueness/overlap invariants are
/// enforced separately in [`TrackedFiles::validate_invariants`].
fn validate_manifest_shape(value: &serde_json::Value) -> Result<()> {
    let errors = jtd_gen::TrackedManifestShape(value);
    if !errors.is_empty() {
        return Err(coded(
            ExitCode::InvalidManifest,
            format!("invalid tracked manifest shape: {}", jtd_errors(&errors)),
        ));
    }

    if let Some(files) = value.get("files").and_then(serde_json::Value::as_array) {
        for (index, entry) in files.iter().enumerate() {
            if entry.is_string() {
                continue;
            }
            let errors = jtd_gen::TrackedEntryShape(entry);
            if !errors.is_empty() {
                return Err(coded(
                    ExitCode::InvalidManifest,
                    format!("invalid tracked entry {index}: {}", jtd_errors(&errors)),
                ));
            }
        }
    }
    Ok(())
}

/// Validates that a tracked path is a safe repo-relative path.
///
/// Tracked paths must be relative, must contain no `..` (or other
/// non-normal) components, and, as defence in depth, must stay inside
/// the repository root when joined under it. Ciphertext lives beside the
/// plaintext as `<name>.secret`, so every tracked path is used both for
/// reads and for sibling writes. This is the shared boundary check used
/// when loading tracked.json and before any path use in hide/reveal, so
/// a malicious tracked.json, committed by any repo writer, cannot make
/// git-veil read or write outside the repository.
pub fn validate_tracked_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(coded(ExitCode::UnsafePath, "Tracked path is empty"));
    }
    if path.is_absolute() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "Tracked path must be relative, got absolute path: {}",
                path.display()
            ),
        ));
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            other => {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "Tracked path contains forbidden {:?} component: {}",
                        other,
                        path.display()
                    ),
                ))
            }
        }
    }
    if !stays_inside_repo_root(path) {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "Tracked path escapes the repository root: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Normalises a repo-relative path to the `/` separator used by git,
/// allowance records, and machine-readable command output.
///
/// On Windows a `PathBuf` formats with `\` separators; those consumers only
/// understand `/`. On Unix a backslash is an ordinary filename character, so
/// it must remain untouched.
pub(crate) fn normalize_separators(relative_path: &str) -> String {
    #[cfg(windows)]
    {
        relative_path.replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        relative_path.to_string()
    }
}

/// Walks a repo-relative path component by component from the canonical
/// repository root and refuses any symlink in the path.
///
/// The final component may be absent when `allow_missing` is true. If it
/// exists it must be a regular file; if it is a directory, symlink, or any
/// other file type the path is refused. Every existing ancestor must be a
/// directory, never a symlink. This gives the caller a hard containment
/// guarantee without relying on `Path::starts_with` on a lexical path.
pub(crate) fn ensure_regular_repo_path(
    repo_root: &Path,
    relative: &Path,
    allow_missing: bool,
) -> Result<()> {
    validate_tracked_path(relative)
        .with_context(|| format!("Invalid tracked path: {}", relative.display()))?;

    let canonical_root =
        fs::canonicalize(repo_root).context("Failed to canonicalise repository root")?;
    let mut current = canonical_root;
    let component_count = relative.components().count();
    for (index, component) in relative.components().enumerate() {
        let Component::Normal(name) = component else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "Tracked path contains forbidden {:?} component: {}",
                    component,
                    relative.display()
                ),
            ));
        };
        current.push(name);
        let is_last = index + 1 == component_count;
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if is_last && allow_missing {
                    return Ok(());
                }
                if !is_last && allow_missing {
                    return Ok(());
                }
                return Err(err).with_context(|| {
                    format!("Failed to stat tracked path: {}", relative.display())
                });
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed to stat tracked path: {}", relative.display())
                });
            }
        };

        if is_last {
            if metadata.file_type().is_symlink() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "tracked path is a symlink. Refusing to read. Remove the link and re-add the real file: {}",
                        relative.display()
                    ),
                ));
            }
            if !metadata.is_file() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!("tracked path is not a regular file: {}", relative.display()),
                ));
            }
        } else if metadata.file_type().is_symlink() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "tracked path traverses a symlinked ancestor. Refusing to read: {}",
                    relative.display()
                ),
            ));
        } else if !metadata.is_dir() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "tracked path traverses a non-directory ancestor: {}",
                    relative.display()
                ),
            ));
        }
    }

    Ok(())
}

/// Defence in depth: the tracked path, as it exists on disk under
/// `repo_root`, must not contain a symlink and must resolve to a regular
/// file or be absent.
///
/// A committed tracked.json can name a path another repo writer has
/// committed as a symlink pointing outside the repository, for example
/// `innocent.txt` pointing at `/home/victim/.ssh/id_rsa`. Opening such a
/// path for reading would leak the link target into ciphertext committed
/// back to the repo (hide), or print or diff it (cat/changes). Writing
/// through it would corrupt the link target or silently replace the link.
/// The shared component walk rejects this, naming the path. A path that
/// does not exist on disk is accepted. For cat/changes/reveal the plaintext
/// is normally absent: the file is hidden and only the `.secret` ciphertext
/// remains.
pub fn ensure_regular_file(repo_root: &Path, file: &Path) -> Result<()> {
    ensure_regular_repo_path(repo_root, file, true)
}

/// Walks a repo-relative directory path component by component from the
/// canonical repository root and refuses any symlink in the path.
///
/// The final component must exist and be a real directory (never a
/// symlink); every existing ancestor must be a directory, never a
/// symlink. This is the directory counterpart of
/// [`ensure_regular_repo_path`], used by `add-file` and `allow` to give
/// the same hard containment guarantee for tracked directories without
/// following symlinks.
pub(crate) fn ensure_directory_repo_path(repo_root: &Path, relative: &Path) -> Result<()> {
    validate_tracked_path(relative)
        .with_context(|| format!("Invalid tracked path: {}", relative.display()))?;

    let canonical_root =
        fs::canonicalize(repo_root).context("Failed to canonicalise repository root")?;
    let mut current = canonical_root;
    let component_count = relative.components().count();
    for (index, component) in relative.components().enumerate() {
        let Component::Normal(name) = component else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "Tracked path contains forbidden {:?} component: {}",
                    component,
                    relative.display()
                ),
            ));
        };
        current.push(name);
        let is_last = index + 1 == component_count;
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("Failed to stat tracked path: {}", relative.display()))?;

        if metadata.file_type().is_symlink() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "tracked path is a symlink. Refusing to read. Remove the link and re-add the real directory: {}",
                    relative.display()
                ),
            ));
        }
        if is_last {
            if !metadata.is_dir() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!("tracked path is not a directory: {}", relative.display()),
                ));
            }
        } else if !metadata.is_dir() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "tracked path traverses a non-directory ancestor: {}",
                    relative.display()
                ),
            ));
        }
    }

    Ok(())
}

/// Walks a repo-relative directory destination path component by component
/// from the canonical repository root and refuses any symlink in the path.
///
/// This is the reveal counterpart of [`ensure_directory_repo_path`]: the
/// destination is normally absent at reveal time, so the final component may
/// be missing (and is not required to be anything when present — an existing
/// destination is refused later by the staging publisher with exit 71). Every
/// existing ancestor must be a real directory, never a symlink, so a
/// symlinked prefix cannot make a staged extraction land outside the
/// repository.
pub(crate) fn ensure_directory_destination_repo_path(
    repo_root: &Path,
    relative: &Path,
) -> Result<()> {
    validate_tracked_path(relative)
        .with_context(|| format!("Invalid tracked path: {}", relative.display()))?;

    let canonical_root =
        fs::canonicalize(repo_root).context("Failed to canonicalise repository root")?;
    let mut current = canonical_root;
    let component_count = relative.components().count();
    for (index, component) in relative.components().enumerate() {
        let Component::Normal(name) = component else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "Tracked path contains forbidden {:?} component: {}",
                    component,
                    relative.display()
                ),
            ));
        };
        current.push(name);
        let is_last = index + 1 == component_count;
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            // A missing component is only a problem for extraction, which
            // refuses a missing destination parent with exit 71.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if is_last {
                    return Ok(());
                }
                return Ok(());
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed to stat tracked path: {}", relative.display())
                });
            }
        };

        if metadata.file_type().is_symlink() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "tracked path is a symlink. Refusing to read. Remove the link and re-add the real directory: {}",
                    relative.display()
                ),
            ));
        }
        if !is_last && !metadata.is_dir() {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "tracked path traverses a non-directory ancestor: {}",
                    relative.display()
                ),
            ));
        }
    }

    Ok(())
}

/// Refuses when the literal user-supplied path names a symlink as its
/// final component or as any existing ancestor.
///
/// Path resolution canonicalises symlinks away, so by the time a path is
/// resolved the fact that the input was a symlink is lost: `docs/link`
/// resolving to `docs/real` would silently track the target. This check
/// runs on the literal input before the resolved path is accepted, so a
/// symlink root (or a symlink ancestor) is refused outright. The
/// repository root itself is reached canonically, so symlinks above it
/// are irrelevant.
pub(crate) fn refuse_literal_symlink_components(repo_root: &Path, user_path: &str) -> Result<()> {
    let canonical_root =
        fs::canonicalize(repo_root).context("Failed to canonicalise repository root")?;
    let path = PathBuf::from(user_path);
    let relative: PathBuf = if path.is_absolute() {
        match path.strip_prefix(&canonical_root) {
            Ok(relative) => relative.to_path_buf(),
            // An absolute path outside the repo was already refused by
            // resolution; nothing further to check here.
            Err(_) => return Ok(()),
        }
    } else {
        path
    };
    validate_tracked_path(&relative)?;

    let mut current = canonical_root;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Ok(());
        };
        current.push(name);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "tracked path is a symlink. Refusing to read. Remove the link and re-add the real directory: {}",
                        relative.display()
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Defence in depth: lexically joins `path` under a repository root and
/// resolves `.`/`..` components. The result must still be inside that
/// root. The component check in `validate_tracked_path` already rejects
/// `..`, so this check enforces the repo-root containment guarantee on
/// its own. If the component rule is ever relaxed, this check still holds
/// the line.
fn stays_inside_repo_root(path: &Path) -> bool {
    // A single representative root suffices. Containment under an
    // absolute root is a lexical property independent of the root's
    // exact name.
    let repo_root = PathBuf::from("/repo");
    let mut normalized = PathBuf::new();
    for component in repo_root.join(path).components() {
        match component {
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::Prefix(_) => return false,
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return false;
                }
            }
            Component::Normal(_) => normalized.push(component.as_os_str()),
        }
    }
    normalized.starts_with(&repo_root)
}

/// How a user-supplied path is resolved to its repo-relative tracked form.
///
/// The commands share one canonicalise-and-strip shape but deliberately
/// differ in two documented ways.
///
/// - whether the plaintext may be absent. `cmd_add_file`, `cmd_cat` and
///   `cmd_changes` require existence for the paths they canonicalise,
///   while `cmd_remove_file` and `cmd_reveal` must work while the file is
///   hidden (hide removed the plaintext, only the `.secret` ciphertext
///   remains).
/// - which path `validate_tracked_path` guards. `cmd_add_file` and
///   `cmd_remove_file` validate the resolved result, which is about to be
///   stored in tracked.json, while `cmd_cat`, `cmd_changes` and
///   `cmd_reveal` validate only the literal relative input.
///
/// The variants pin down each caller's exact contract.
/// [`resolve_repo_relative_input`] enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathResolveMode {
    /// `cmd_add_file`: the input must exist. Both absolute and relative inputs
    /// are canonicalised against the canonical repo root (symlinks
    /// resolved, `..` collapsed) before stripping, and the resolved path
    /// is validated.
    CanonicaliseRequireExists,
    /// `cmd_remove_file`: no existence requirement. Absolute inputs are
    /// stripped lexically against the canonical repo root, relative inputs
    /// are taken as-is, and the resolved path is validated.
    LexicalStripValidateResolved,
    /// `cmd_cat` / `cmd_changes`: absolute inputs must exist and are
    /// canonicalised before stripping. Relative inputs are taken as-is
    /// after validation. The stripped absolute-derived path is not
    /// re-validated. The caller's tracked-file membership check guards it.
    CanonicaliseAbsoluteValidateRelative,
    /// `cmd_reveal`: no existence requirement. Absolute inputs are
    /// stripped lexically. Relative inputs are taken as-is after
    /// validation. The stripped path is not re-validated.
    LexicalStripValidateRelative,
}

/// Resolves a user-supplied path to its repo-relative tracked form,
/// according to `mode`.
///
/// `root_verb` names the command's action for the "cannot operate on the
/// repository root itself" error (e.g. `"track"`, `"remove"`, `"cat"`,
/// `"reveal"`, `"check"`).
pub(crate) fn resolve_repo_relative_input(
    repo_root: &Path,
    user_path: &str,
    mode: PathResolveMode,
    root_verb: &str,
) -> Result<PathBuf> {
    let canonical_root =
        fs::canonicalize(repo_root).context("Failed to canonicalise repository root")?;
    let path = PathBuf::from(user_path);

    match mode {
        PathResolveMode::CanonicaliseRequireExists => {
            let canonical = fs::canonicalize(canonical_root.join(&path))
                .with_context(|| format!("File not found: {}", user_path))?;
            let relative = canonical
                .strip_prefix(&canonical_root)
                .map_err(|_| {
                    coded(
                        ExitCode::UnsafePath,
                        format!(
                            "File is outside the repository: {} resolving to {}",
                            user_path,
                            canonical.display()
                        ),
                    )
                })?
                .to_path_buf();
            if relative.as_os_str().is_empty() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "Cannot {} the repository root itself: {}",
                        root_verb, user_path
                    ),
                ));
            }
            validate_tracked_path(&relative)
                .with_context(|| format!("Invalid path for tracked file: {}", user_path))?;
            Ok(relative)
        }
        PathResolveMode::LexicalStripValidateResolved => {
            let relative: PathBuf = if path.is_absolute() {
                path.strip_prefix(&canonical_root)
                    .map_err(|_| {
                        coded(
                            ExitCode::UnsafePath,
                            format!("File is outside the repository: {}", user_path),
                        )
                    })?
                    .to_path_buf()
            } else {
                path
            };
            if relative.as_os_str().is_empty() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "Cannot {} the repository root itself: {}",
                        root_verb, user_path
                    ),
                ));
            }
            validate_tracked_path(&relative)
                .with_context(|| format!("Invalid path for tracked file: {}", user_path))?;
            Ok(relative)
        }
        PathResolveMode::CanonicaliseAbsoluteValidateRelative => {
            let relative: PathBuf = if path.is_absolute() {
                let canonical = fs::canonicalize(&path)
                    .with_context(|| format!("File not found: {}", user_path))?;
                canonical
                    .strip_prefix(&canonical_root)
                    .map_err(|_| {
                        coded(
                            ExitCode::UnsafePath,
                            format!(
                                "File is outside the repository: {} resolving to {}",
                                user_path,
                                canonical.display()
                            ),
                        )
                    })?
                    .to_path_buf()
            } else {
                validate_tracked_path(&path)
                    .with_context(|| format!("Invalid path: {}", user_path))?;
                path
            };
            if relative.as_os_str().is_empty() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "Cannot {} the repository root itself: {}",
                        root_verb, user_path
                    ),
                ));
            }
            Ok(relative)
        }
        PathResolveMode::LexicalStripValidateRelative => {
            let relative: PathBuf = if path.is_absolute() {
                path.strip_prefix(&canonical_root)
                    .map_err(|_| {
                        coded(
                            ExitCode::UnsafePath,
                            format!("File is outside the repository: {}", user_path),
                        )
                    })?
                    .to_path_buf()
            } else {
                validate_tracked_path(&path)
                    .with_context(|| format!("Invalid path: {}", user_path))?;
                path
            };
            if relative.as_os_str().is_empty() {
                return Err(coded(
                    ExitCode::UnsafePath,
                    format!(
                        "Cannot {} the repository root itself: {}",
                        root_verb, user_path
                    ),
                ));
            }
            Ok(relative)
        }
    }
}

impl TrackedFiles {
    /// Loads and validates the tracked manifest at `path`.
    ///
    /// A missing file is the empty manifest. The raw JSON is validated
    /// against the generated JTD validators first (shape, then each typed
    /// entry), then parsed, then every path and manifest invariant is
    /// checked. A malicious committed manifest cannot reach any command
    /// with an unsafe, duplicate, or overlapping entry.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path).context("Failed to read tracked files")?;
        let value: serde_json::Value =
            serde_json::from_str(&content).context("Failed to parse tracked files JSON")?;
        validate_manifest_shape(&value)?;
        let tracked: TrackedFiles =
            serde_json::from_value(value).context("Failed to parse tracked files JSON")?;
        tracked.validate_invariants()?;
        Ok(tracked)
    }

    /// Serializes the manifest to `path` atomically. File entries keep the
    /// legacy string form; directory entries are typed objects.
    pub fn save(&self, path: &Path) -> Result<()> {
        let content =
            serde_json::to_string_pretty(self).context("Failed to serialize tracked files")?;
        write_atomic(path, content.as_bytes()).context("Failed to write tracked files")?;
        Ok(())
    }

    /// Iterates over every tracked path, in manifest order.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.entries.iter().map(|entry| entry.path.as_path())
    }

    /// True when `path` is tracked.
    pub fn contains(&self, path: &Path) -> bool {
        self.entries.iter().any(|entry| entry.path == path)
    }

    /// The kind of `path`, when it is tracked.
    pub fn kind_of(&self, path: &Path) -> Option<TrackedKind> {
        self.entries
            .iter()
            .find(|entry| entry.path == path)
            .map(|entry| entry.kind)
    }

    /// The number of tracked entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Tracks `path` as a file. Refuses unsafe paths, duplicate paths,
    /// ancestor/descendant overlaps, and in-place kind changes.
    pub fn add_file(&mut self, path: PathBuf) -> Result<()> {
        self.add_entry(TrackedEntry {
            path,
            kind: TrackedKind::File,
        })
    }

    /// Tracks `path` as a directory. Refuses unsafe paths, duplicate
    /// paths, ancestor/descendant overlaps, and in-place kind changes.
    pub fn add_directory(&mut self, path: PathBuf) -> Result<()> {
        self.add_entry(TrackedEntry {
            path,
            kind: TrackedKind::Directory,
        })
    }

    /// Untracks `path` if present. Returns true when an entry was removed.
    pub fn remove(&mut self, path: &Path) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.path != path);
        self.entries.len() != before
    }

    /// The shared add enforcement: safe path, unique path, no
    /// ancestor/descendant overlap, no in-place kind change.
    fn add_entry(&mut self, entry: TrackedEntry) -> Result<()> {
        validate_tracked_path(&entry.path)?;

        if let Some(existing) = self.entries.iter().find(|e| e.path == entry.path) {
            if existing.kind != entry.kind {
                return Err(coded(
                    ExitCode::InvalidManifest,
                    format!(
                        "cannot change tracked path {} from {} to {}: remove-file then add-file",
                        entry.path.display(),
                        existing.kind.as_str(),
                        entry.kind.as_str()
                    ),
                ));
            }
            return Err(coded(
                ExitCode::InvalidManifest,
                format!("path is already tracked: {}", entry.path.display()),
            ));
        }

        for existing in &self.entries {
            if entry.path.starts_with(&existing.path) || existing.path.starts_with(&entry.path) {
                return Err(coded(
                    ExitCode::InvalidManifest,
                    format!(
                        "cannot track {}: it overlaps tracked path {}",
                        entry.path.display(),
                        existing.path.display()
                    ),
                ));
            }
        }

        self.entries.push(entry);
        Ok(())
    }

    /// Post-load enforcement: every entry path is safe, paths are unique,
    /// and no tracked path is an ancestor or descendant of another.
    fn validate_invariants(&self) -> Result<()> {
        for entry in &self.entries {
            validate_tracked_path(&entry.path)
                .with_context(|| format!("Invalid tracked entry: {}", entry.path.display()))?;
        }

        for (index, entry) in self.entries.iter().enumerate() {
            for other in self.entries.iter().skip(index + 1) {
                if entry.path == other.path {
                    return Err(coded(
                        ExitCode::InvalidManifest,
                        format!("duplicate tracked path: {}", entry.path.display()),
                    ));
                }
                if entry.path.starts_with(&other.path) || other.path.starts_with(&entry.path) {
                    return Err(coded(
                        ExitCode::InvalidManifest,
                        format!(
                            "overlapping tracked paths: {} and {}",
                            entry.path.display(),
                            other.path.display()
                        ),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Gets the email configured in git config user.email.
pub fn get_git_config_email(repo_root: &Path) -> Result<String> {
    let output = Command::new("git")
        .args(["config", "user.email"])
        .current_dir(repo_root)
        .output()
        .context("Failed to execute git config user.email")?;

    if !output.status.success() {
        anyhow::bail!("git config user.email is not set");
    }

    let email = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if email.is_empty() {
        anyhow::bail!("git config user.email is empty");
    }

    Ok(email)
}
