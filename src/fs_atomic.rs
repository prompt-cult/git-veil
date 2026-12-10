//! Crash-safe atomic file replacement for all git-veil state writes.
//!
//! Every durable state file this tool writes (keyring, trust.json,
//! tracked.json, the key store, ciphertext `.secret` files, restored
//! plaintext) goes through [`write_atomic`]. A plain `fs::write`
//! truncates the target in place, so a crash mid-write leaves
//! half-written state. For a secrets tool the worst case is a torn
//! private key store, which bricks all decryption access and fails
//! closed, or a torn plaintext/ciphertext pair, which loses data. The
//! write-temp-then-rename sequence below is atomic on POSIX and Windows
//! same-volume, so the target is always either the old content or the
//! new content, never a mix.
//!
//! The key stores are appends (identities.txt, recipients.txt). Their
//! atomic-append shape is read-existing plus a [`write_atomic`] of the
//! whole accumulated content. The O(n) rewrite per append is the
//! accepted trade: a torn store of private keys bricks all decryption
//! access, so a partial write must never be possible.

use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

/// Atomically replaces the file at `path` with `bytes`.
///
/// The sequence writes to `<path>.tmp-<pid>` in the same directory, so
/// the rename stays on one volume and can never degrade into a copy. It
/// fsyncs the file, renames it over the target, then best-effort fsyncs
/// the parent directory so the rename itself survives a crash. Directory
/// fsync is not portable, so errors there are ignored by design.
///
/// On any failure the original target is untouched and the temp file is
/// removed. The temp name is per-target (`<name>.tmp-<pid>`), so two
/// different files never collide even within one process.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_impl(path, bytes, None)
}

/// [`write_atomic`] with an explicit creation mode (Unix only). It is for
/// files git-veil creates that hold private key material, such as
/// `identities.txt` and the permissions acknowledgment, so they land 0600
/// regardless of the process umask. Repo working-tree files keep
/// [`write_atomic`].
#[cfg(unix)]
pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_atomic_impl(path, bytes, Some(mode))
}

/// Non-Unix fallback: Windows ACLs are a different permission model, so
/// the mode is advisory only and the write is a plain atomic write.
#[cfg(not(unix))]
pub fn write_atomic_mode(path: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    write_atomic_impl(path, bytes, None)
}

/// Writes `bytes` to a fresh destination created with mode `mode` (Unix),
/// never truncating or replacing an existing file or symlink.
///
/// Unlike [`write_atomic`], the destination is created new (O_EXCL
/// semantics): if anything already exists at `path` — a regular file, a
/// directory, or a symlink, including a dangling one — the open fails and
/// the destination is left untouched. The mode is applied at creation and
/// then pinned again after the write with [`std::fs::set_permissions`],
/// so the file lands exactly `mode` regardless of the process umask. For
/// export-archive, this is the "new file, mode 0600, never overwrite"
/// contract.
#[cfg(unix)]
pub fn write_new_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(mode);
    let mut file = options
        .open(path)
        .with_context(|| format!("Failed to create a new file at {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("Failed to write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Failed to fsync {}", path.display()))?;
    drop(file);
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))?;
    Ok(())
}

/// Non-Unix fallback: Windows ACLs are a different permission model, so
/// the mode is advisory only and the write is a plain create-new write.
#[cfg(not(unix))]
pub fn write_new_atomic_mode(path: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = options
        .open(path)
        .with_context(|| format!("Failed to create a new file at {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("Failed to write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Failed to fsync {}", path.display()))?;
    Ok(())
}

fn write_atomic_impl(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let file_name = path.file_name().with_context(|| {
        format!(
            "Cannot atomically write to a path with no file name: {}",
            path.display()
        )
    })?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        "{}.tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        seq
    ));

    let result = (|| -> Result<()> {
        let mut tmp = open_temp_file(&tmp_path, mode)
            .with_context(|| format!("Failed to create temp file {}", tmp_path.display()))?;
        tmp.write_all(bytes)
            .with_context(|| format!("Failed to write temp file {}", tmp_path.display()))?;
        tmp.sync_all()
            .with_context(|| format!("Failed to fsync temp file {}", tmp_path.display()))?;
        drop(tmp);
        fs::rename(&tmp_path, path)
            .with_context(|| format!("Failed to atomically replace {}", path.display()))?;
        // Best-effort durability of the rename itself. Several platforms
        // and some filesystems reject fsync on directories.
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        // Never leave a stale temp behind on a failed write.
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

#[cfg(unix)]
fn open_temp_file(tmp_path: &Path, mode: Option<u32>) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    // No explicit mode = umask default (File::create semantics), so repo
    // working-tree files are not permission-policed.
    if let Some(mode) = mode {
        options.mode(mode);
    }
    options.open(tmp_path)
}

#[cfg(not(unix))]
fn open_temp_file(tmp_path: &Path, _mode: Option<u32>) -> std::io::Result<File> {
    File::create(tmp_path)
}
