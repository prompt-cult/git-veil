use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::commands::hide::{encrypted_path_for, ensure_ciphertext_beside_plaintext};
use crate::exit_codes::{coded, ExitCode};
use crate::key_discovery::discover_x25519_private_key;
use crate::tracked_files::{
    ensure_regular_file, resolve_repo_relative_input, PathResolveMode, TrackedKind,
};
use crate::{decrypt_with_x25519_private_key, verify_keyring_against_trust, TrackedFiles};

/// Decrypts a single tracked file to stdout without touching disk state.
///
/// The user-supplied path is resolved to its repo-relative form the same way
/// cmd_add_file/cmd_remove_file resolve paths (canonicalise-and-strip). Relative paths
/// resolve against `repo_root`. Tracked paths are stored repo-relative and
/// are validated, so the ciphertext path can never escape the repository
/// root.
pub fn cmd_cat(
    repo_root: &Path,
    file: &str,
    email: &str,
    remote_name: &str,
    key_store: &Path,
) -> Result<Vec<u8>> {
    // Verify the keyring signature first. Never decrypt against an
    // unverified keyring.
    let (_, _, keyring) = verify_keyring_against_trust(repo_root, remote_name, key_store)?;

    // Find user's entry
    let entry = keyring.find_by_email(email).ok_or_else(|| {
        coded(
            ExitCode::PrincipalNotInKeyring,
            "user not found in the keyring. Check the principal, or ask the owner to add it"
                .to_string(),
        )
    })?;

    // Find the user's X25519 private key by its public key encoding (exit
    // code 21 with the create-and-back-up recipe when absent)
    let private_key = discover_x25519_private_key(key_store, &entry.public_key)?;

    // Load tracked files
    let tracked_path = repo_root.join(".git-veil/tracked.json");
    let tracked = TrackedFiles::load(&tracked_path)?;

    // Resolve the user-supplied path to its repo-relative form
    let relative = resolve_repo_relative_input(
        repo_root,
        file,
        PathResolveMode::CanonicaliseAbsoluteValidateRelative,
        "cat",
    )?;

    // The tracked path must be a file. cat is file-only: a tracked
    // directory is refused (its ciphertext is an archive, not a plaintext
    // stream); use export-archive or reveal instead.
    let kind = tracked
        .kind_of(&relative)
        .ok_or_else(|| anyhow::anyhow!("file not tracked: {}. Add it before reading it", file))?;
    if kind == TrackedKind::Directory {
        return Err(coded(
            ExitCode::UnsafePath,
            format!(
                "cat is file-only: {} is a tracked directory. Use git-veil export-archive to write the decrypted archive, or git-veil reveal to materialise the tree. Error code 71.",
                relative.display()
            ),
        ));
    }

    // Lstat gate. Refuse if the tracked path is a committed symlink or not
    // a regular file. An absent path is fine. The plaintext is normally
    // hidden.
    ensure_regular_file(repo_root, &relative)?;

    // Compute encrypted path
    let encrypted_path = encrypted_path_for(repo_root, &relative);

    // Defence in depth: the ciphertext must stay inside the repository
    // root, beside its plaintext
    ensure_ciphertext_beside_plaintext(repo_root, &relative, &encrypted_path)?;

    // Check encrypted file exists
    if !encrypted_path.exists() {
        anyhow::bail!(
            "encrypted file not found: {}. Hide it first to create it",
            encrypted_path.display()
        );
    }

    // Read encrypted content
    let ciphertext = fs::read(&encrypted_path).with_context(|| {
        format!(
            "Failed to read encrypted file: {}",
            encrypted_path.display()
        )
    })?;

    // Decrypt
    let plaintext = decrypt_with_x25519_private_key(&ciphertext, &private_key)?;

    // Write plaintext to stdout
    std::io::stdout()
        .write_all(&plaintext)
        .context("Failed to write plaintext to stdout")?;
    std::io::stdout()
        .flush()
        .context("Failed to flush stdout")?;

    Ok(plaintext)
}
