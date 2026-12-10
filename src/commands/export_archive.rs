//! `git-veil export-archive <tracked-directory> <output-path>` writes the
//! exact decrypted tar.gz archive bytes of a tracked directory to a new
//! path — the inspection counterpart to `cat` for directory secrets.
//!
//! The command verifies the ring, resolves the tracked directory, decrypts
//! its sibling `<directory>.secret`, validates the complete archive in
//! memory, and writes the exact decrypted bytes to `output` without
//! unpacking or repacking (docs/src/design.md, "Directory hide, reveal,
//! and archive export"). The output may be outside the repository. Its
//! parent must exist, and the destination must be absent and not a symlink
//! (exit 71). On Unix the new file is mode 0600 and is never overwritten.
//! An in-repo output that is not gitignored warns with error code 41;
//! ignore rules are never rewritten.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::commands::add_file::is_gitignored;
use crate::commands::hide::{encrypted_path_for, ensure_ciphertext_beside_plaintext};
use crate::directory_archive::parse_directory_archive;
use crate::exit_codes::{coded, ExitCode};
use crate::fs_atomic::write_new_atomic_mode;
use crate::key_discovery::discover_x25519_private_key;
use crate::tracked_files::normalize_separators;
use crate::tracked_files::{
    resolve_repo_relative_input, validate_tracked_path, PathResolveMode, TrackedKind,
};
use crate::{decrypt_with_x25519_private_key, verify_keyring_against_trust, TrackedFiles};

/// Exports the exact decrypted archive bytes of a tracked directory.
///
/// `directory` names a tracked directory (repo-relative or absolute within
/// the repository). `output` is the destination path for the decrypted
/// archive bytes; it may be outside the repository. The tracked path is
/// resolved the way `reveal` resolves paths, and must already be tracked
/// with the directory kind — a file kind, an unknown name, or an unsafe
/// path refuses with the path-safety code (71).
///
/// The write is guarded: the destination's parent must exist, the
/// destination must be absent and not a symlink (exit 71), and the bytes
/// are written as a new 0600 file that is never overwritten. After the
/// write, an output that landed inside the repository and is not
/// gitignored prints a code-41 warning on stderr; the exit stays 0 and
/// ignore rules are never touched.
pub fn cmd_export_archive(
    repo_root: &Path,
    email: &str,
    remote_name: &str,
    key_store: &Path,
    directory: &str,
    output: &Path,
) -> Result<()> {
    // Verify the keyring signature first; the exported payload is secret
    // material and must come from the ring trust verification returned.
    let (_, _, keyring) = verify_keyring_against_trust(repo_root, remote_name, key_store)?;

    // Find the user's entry and X25519 private key (exit 21 when absent).
    let entry = keyring.find_by_email(email).ok_or_else(|| {
        coded(
            ExitCode::PrincipalNotInKeyring,
            "user not found in the keyring. Check the principal, or ask the owner to add it"
                .to_string(),
        )
    })?;
    let private_key = discover_x25519_private_key(key_store, &entry.public_key)?;

    // The named path must be tracked with the directory kind. A tracked
    // file is cat's job; an unknown name is a path-safety refusal.
    let tracked_path = repo_root.join(".git-veil/tracked.json");
    let tracked = TrackedFiles::load(&tracked_path)?;
    let relative = resolve_repo_relative_input(
        repo_root,
        directory,
        PathResolveMode::LexicalStripValidateRelative,
        "export-archive",
    )?;
    match tracked.kind_of(&relative) {
        Some(TrackedKind::Directory) => {}
        Some(TrackedKind::File) => {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "refusing to export-archive: {} is a tracked file, not a tracked directory. \
                     Use cat for a file. Error code 71.",
                    relative.to_string_lossy()
                ),
            ));
        }
        None => {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "refusing to export-archive: {} is not a tracked path in .git-veil/tracked.json. \
                     Track it with git-veil add-file first. Error code 71.",
                    relative.to_string_lossy()
                ),
            ));
        }
    }
    validate_tracked_path(&relative)
        .with_context(|| format!("Refusing unsafe tracked path: {}", relative.display()))?;

    // Compute the sibling ciphertext and read it with the same defence-in-
    // depth checks as hide/reveal/cat: it must sit beside its plaintext
    // inside the repository and be a regular file, never a symlink.
    let encrypted_path = encrypted_path_for(repo_root, &relative);
    ensure_ciphertext_beside_plaintext(repo_root, &relative, &encrypted_path)?;
    if !encrypted_path.exists() {
        anyhow::bail!(
            "encrypted file not found: {}. Hide it first to create it",
            encrypted_path.display()
        );
    }
    let ciphertext = fs::read(&encrypted_path).with_context(|| {
        format!(
            "Failed to read encrypted file: {}",
            encrypted_path.display()
        )
    })?;

    // Decrypt, then validate the complete archive before any write:
    // malformed or unsupported structure exits 74, unsafe names exit 71,
    // resource limits exit 70. The validated bytes are exactly what is
    // written — no unpacking, no repacking.
    let plaintext = decrypt_with_x25519_private_key(&ciphertext, &private_key)?;
    parse_directory_archive(&plaintext)?;

    // Destination guards: the parent must exist, and the destination must
    // be absent and not a symlink (exit 71). The create-new write below is
    // the hard backstop that never overwrites anything.
    let parent = output_parent(output);
    if !parent.is_dir() {
        return Err(coded(
            ExitCode::UnsafePath,
            format!("output parent does not exist: {}", parent.display()),
        ));
    }
    match fs::symlink_metadata(output) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(coded(
                ExitCode::UnsafePath,
                format!("output path is a symlink: {}", output.display()),
            ));
        }
        Ok(_) => {
            return Err(coded(
                ExitCode::UnsafePath,
                format!("output path already exists: {}", output.display()),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Failed to stat output path: {}", output.display()));
        }
    }

    write_new_atomic_mode(output, &plaintext, 0o600)
        .with_context(|| format!("Failed to write exported archive to {}", output.display()))?;

    // In-repo unignored output is a leakage warning only: a blind `git
    // add -A` would commit the decrypted archive. Ignore rules are never
    // rewritten (error code 41, the exit stays 0).
    if let Some(relative_output) = repo_relative_output(repo_root, output)? {
        let normalized = normalize_separators(&relative_output.to_string_lossy());
        if !is_gitignored(repo_root, &normalized)? {
            eprintln!(
                "warning: the export output is not git-ignored with error code 41. A blind add of every file would commit it: {}",
                output.display()
            );
        }
    }

    println!("Exported archive: {}", output.display());
    Ok(())
}

/// The effective parent of `output`: a bare file name has the current
/// directory as its parent.
fn output_parent(output: &Path) -> &Path {
    match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// The repo-relative form of `output` when it lands inside the repository.
///
/// The output does not exist before the write, so containment is decided
/// on its canonical parent: a canonical parent beneath the canonical
/// repository root means the final component lands inside the repository.
/// A parent that canonicalises outside the root (for example through a
/// symlink that leaves the repository) is not in-repo.
fn repo_relative_output(repo_root: &Path, output: &Path) -> Result<Option<PathBuf>> {
    let canonical_root =
        fs::canonicalize(repo_root).context("Failed to canonicalise repository root")?;
    let canonical_parent = fs::canonicalize(output_parent(output))
        .with_context(|| format!("Failed to canonicalise output parent: {}", output.display()))?;
    let joined = canonical_parent.join(output.file_name().unwrap_or_default());
    Ok(joined
        .strip_prefix(&canonical_root)
        .ok()
        .map(|relative| relative.to_path_buf()))
}
