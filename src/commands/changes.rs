use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::commands::hide::{encrypted_path_for, ensure_ciphertext_beside_plaintext};
use crate::directory_archive::{pack_directory, parse_directory_archive, ArchiveEntry, EntryKind};
use crate::exit_codes::{coded, ExitCode};
use crate::key_discovery::discover_x25519_private_key;
use crate::tracked_files::{
    ensure_regular_file, normalize_separators, resolve_repo_relative_input, PathResolveMode,
    TrackedKind,
};
use crate::{decrypt_with_x25519_private_key, verify_keyring_against_trust, TrackedFiles};

/// Splits bytes into lines on '\n' for the compact text diff.
fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    bytes.split(|&b| b == b'\n').collect()
}

/// Formats a repo-relative path for stable, machine-readable output.
fn display_repo_relative(path: &Path) -> String {
    normalize_separators(&path.to_string_lossy())
}

/// Reports where the on-disk plaintext differs from the last hidden
/// (encrypted) version.
///
/// Differences are data, not errors: the returned list names the tracked
/// files whose plaintext differs from the decrypted ciphertext. Directories
/// are repacked deterministically and compared as archives; their inner added,
/// removed, and changed paths are returned and reported instead. stdout
/// carries only the diff data: a `changed: <file>` header per differing
/// file plus its `-`/`+` lines. Unchanged paths print nothing. Skip
/// conditions (no ciphertext, plaintext absent because hidden, a binary
/// size difference) and the closing summary are notes on stderr, never
/// stdout chatter. Paths with no ciphertext, or with no plaintext on
/// disk, are skipped with a note and are not counted as changed.
///
/// The user-supplied paths are resolved to their repo-relative forms the
/// same way cmd_cat resolves them (canonicalise-and-strip, relative paths
/// resolve against `repo_root`), and must match entries in tracked.json.
/// Tracked paths are stored repo-relative and are validated, so the
/// ciphertext path can never escape the repository root.
pub fn cmd_changes(
    repo_root: &Path,
    files: Vec<String>,
    email: &str,
    remote_name: &str,
    key_store: &Path,
) -> Result<Vec<PathBuf>> {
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

    // Resolve the requested files to their repo-relative tracked forms
    let targets: Vec<PathBuf> = if files.is_empty() {
        tracked.paths().map(Path::to_path_buf).collect()
    } else {
        let mut resolved = Vec::new();
        for file in &files {
            let relative = resolve_repo_relative_input(
                repo_root,
                file,
                PathResolveMode::CanonicaliseAbsoluteValidateRelative,
                "check",
            )?;

            if !tracked.contains(&relative) {
                anyhow::bail!("file not tracked: {}. Add it before checking it", file);
            }

            resolved.push(relative);
        }
        resolved
    };

    let mut changed = Vec::new();
    for file in &targets {
        // Compute encrypted path
        let encrypted_path = encrypted_path_for(repo_root, file);

        // Defence in depth: the ciphertext must stay inside the repository
        // root, beside its plaintext
        ensure_ciphertext_beside_plaintext(repo_root, file, &encrypted_path)?;

        // No ciphertext yet: the file was never hidden
        if !encrypted_path.exists() {
            eprintln!("no hidden version: {}", display_repo_relative(file));
            continue;
        }

        // The manifest owns the kind even while the plaintext is hidden.
        if tracked.kind_of(file) == Some(TrackedKind::Directory) {
            report_directory_changes(repo_root, file, &encrypted_path, &private_key, &mut changed)?;
            continue;
        }

        // Lstat gate. Refuse if the tracked path is a committed symlink.
        // Reading the on-disk plaintext through it would diff and print
        // the link target outside the repository.
        ensure_regular_file(repo_root, file)?;

        // Plaintext absent: the file is still hidden
        let on_disk = match fs::read(repo_root.join(file)) {
            Ok(bytes) => bytes,
            Err(_) => {
                eprintln!(
                    "not present on disk because it is hidden: {}",
                    display_repo_relative(file)
                );
                continue;
            }
        };

        // Read encrypted content
        let ciphertext = fs::read(&encrypted_path).with_context(|| {
            format!(
                "Failed to read encrypted file: {}",
                encrypted_path.display()
            )
        })?;

        // Decrypt
        let hidden = decrypt_with_x25519_private_key(&ciphertext, &private_key)?;

        if hidden == on_disk {
            // Unchanged is silence: stdout carries only diff data.
            continue;
        }

        // Differ: preserve the file command's compact stdout/stderr split.
        if !hidden.contains(&0u8) && !on_disk.contains(&0u8) {
            println!("changed: {}", display_repo_relative(file));
        }
        print_content_diff(&hidden, &on_disk, file);
        changed.push(file.clone());
    }

    eprintln!("{} files with changes", changed.len());
    Ok(changed)
}

/// Compares the deterministic current-directory payload with the decrypted
/// archive and reports inner paths. The archive parser enforces the entry and
/// uncompressed-size limits for the saved payload; the packer enforces the
/// same limits for the current tree.
fn report_directory_changes(
    repo_root: &Path,
    directory: &Path,
    encrypted_path: &Path,
    private_key: &age::x25519::Identity,
    changed: &mut Vec<PathBuf>,
) -> Result<()> {
    let root = repo_root.join(directory);
    match fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            // Let the shared walker produce the documented unsafe-path
            // refusal for a symlink or non-directory at a directory path.
            pack_directory(&root)?;
            unreachable!("the walker rejects non-directories");
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "not present on disk because it is hidden: {}",
                display_repo_relative(directory)
            );
            return Ok(());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to stat tracked directory: {}", root.display()));
        }
    }

    let ciphertext = fs::read(encrypted_path).with_context(|| {
        format!(
            "Failed to read encrypted file: {}",
            encrypted_path.display()
        )
    })?;
    let hidden = decrypt_with_x25519_private_key(&ciphertext, private_key)?;
    let current = pack_directory(&root)?;
    if hidden == current {
        return Ok(());
    }

    let old_archive = parse_directory_archive(&hidden)?;
    let new_archive = parse_directory_archive(&current)?;
    let mut entries: BTreeMap<&Path, (Option<&ArchiveEntry>, Option<&ArchiveEntry>)> =
        BTreeMap::new();
    for entry in &old_archive.entries {
        entries.entry(&entry.path).or_insert((None, None)).0 = Some(entry);
    }
    for entry in &new_archive.entries {
        entries.entry(&entry.path).or_insert((None, None)).1 = Some(entry);
    }

    for (inner, (old, new)) in entries {
        let path = directory.join(inner);
        match (old, new) {
            (None, Some(_)) => {
                println!("added: {}", display_repo_relative(&path));
                changed.push(path);
            }
            (Some(_), None) => {
                println!("removed: {}", display_repo_relative(&path));
                changed.push(path);
            }
            (Some(old), Some(new)) => {
                if old.kind != new.kind
                    || old.executable != new.executable
                    || old.content != new.content
                {
                    println!("changed: {}", display_repo_relative(&path));
                    if old.kind == EntryKind::File && new.kind == EntryKind::File {
                        print_content_diff(&old.content, &new.content, &path);
                    }
                    changed.push(path);
                }
            }
            (None, None) => unreachable!("union of both archives"),
        }
    }
    Ok(())
}

/// Prints the existing compact text diff, or a size note for binary content.
fn print_content_diff(hidden: &[u8], on_disk: &[u8], path: &Path) {
    let hidden_is_text = !hidden.contains(&0u8);
    let on_disk_is_text = !on_disk.contains(&0u8);
    if hidden_is_text && on_disk_is_text {
        let old_lines = split_lines(hidden);
        let new_lines = split_lines(on_disk);
        let count = old_lines.len().max(new_lines.len());
        for i in 0..count {
            match (old_lines.get(i), new_lines.get(i)) {
                (Some(old), Some(new)) if old == new => {}
                (Some(old), Some(new)) => {
                    println!("- {}", String::from_utf8_lossy(old));
                    println!("+ {}", String::from_utf8_lossy(new));
                }
                (Some(old), None) => {
                    println!("- {}", String::from_utf8_lossy(old));
                }
                (None, Some(new)) => {
                    println!("+ {}", String::from_utf8_lossy(new));
                }
                (None, None) => unreachable!("loop bounded by max of both lengths"),
            }
        }
    } else {
        eprintln!(
            "differs in size {} bytes against {} bytes: {}",
            hidden.len(),
            on_disk.len(),
            display_repo_relative(path)
        );
    }
}
