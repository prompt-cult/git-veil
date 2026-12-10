use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::commands::add_file::{is_tracked_in_git, output_status_message};
use crate::commands::hide::{encrypted_path_for, ensure_ciphertext_beside_plaintext};
use crate::directory_archive::{extract_staged, parse_directory_archive, Archive};
use crate::exit_codes::{coded, ExitCode};
use crate::fs_atomic::write_atomic;
use crate::key_discovery::discover_x25519_private_key;
use crate::tracked_files::{
    ensure_directory_destination_repo_path, ensure_regular_file, resolve_repo_relative_input,
    validate_tracked_path, PathResolveMode, TrackedKind,
};
use crate::{decrypt_with_x25519_private_key, verify_keyring_against_trust, TrackedFiles};

/// Refuses (exit 43) when the tracked plaintext path is tracked in the git
/// index. See docs/src/design.md "Ignore safety" gate 4.
fn ensure_not_tracked_in_git(repo_root: &Path, file: &Path) -> Result<()> {
    if is_tracked_in_git(repo_root, file)? {
        return Err(coded(
            ExitCode::PlaintextTracked,
            "refusing to overwrite a file tracked in git. It is repository content \
             not a git-veil secret. A committed ciphertext for it may be attacker-nominated. \
             See the plaintext handling documentation. Error code 43"
                .to_string(),
        ));
    }
    Ok(())
}

/// Refuses (exit 43) when any repo-relative candidate path — the destination
/// root or an archived file path — is tracked in the git index, staged or
/// committed. One `git ls-files` listing serves every candidate: the archive
/// resource limit allows up to 100,000 entries, so a per-path process spawn
/// is not acceptable.
///
/// A directory candidate matches when any tracked file lies beneath it, the
/// same expansion `git ls-files --error-unmatch` performs for a directory
/// pathspec. The comparison is case-insensitive, matching the shared
/// [`is_tracked_in_git`] fallback.
fn ensure_none_tracked_in_git(repo_root: &Path, candidates: &[PathBuf]) -> Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }
    let output = Command::new("git")
        .current_dir(repo_root)
        .args(["--literal-pathspecs", "ls-files", "-z"])
        .output()
        .context("Failed to run git ls-files")?;
    match output.status.code() {
        Some(0) | Some(1) => {}
        _ => anyhow::bail!("{}", output_status_message("git ls-files", &output)),
    }
    let tracked: Vec<&[u8]> = output.stdout.split(|byte| *byte == 0).collect();
    for candidate in candidates {
        let wanted = candidate.to_string_lossy();
        let wanted_bytes = wanted.as_bytes();
        let hit = tracked.iter().any(|entry| {
            entry.eq_ignore_ascii_case(wanted_bytes)
                || (entry.len() > wanted_bytes.len()
                    && entry[wanted_bytes.len()] == b'/'
                    && entry[..wanted_bytes.len()].eq_ignore_ascii_case(wanted_bytes))
        });
        if hit {
            return Err(coded(
                ExitCode::PlaintextTracked,
                format!(
                    "refusing to overwrite a path tracked in git: {}. It is repository content \
                     not a git-veil secret. A committed ciphertext for it may be attacker-nominated. \
                     See the plaintext handling documentation. Error code 43",
                    candidate.display()
                ),
            ));
        }
    }
    Ok(())
}

/// One prepared reveal result: a validated plaintext or directory archive
/// held in memory before any disk write (phase 1).
enum Prepared {
    /// A regular file secret ready to be written atomically.
    File { file: PathBuf, plaintext: Vec<u8> },
    /// A validated directory archive ready to be staged and published.
    Directory { file: PathBuf, archive: Archive },
}

/// Decrypts tracked files and directories using the user's private key.
///
/// `files` names the working set: reveal covers exactly the named paths.
/// Each is resolved with the plaintext-absent rule (the plaintext is
/// normally absent at reveal time, so the name need not exist on disk),
/// and must already be tracked - an unknown or untracked name refuses
/// with the path-safety code (71). Reveal is ungated: ring membership is
/// the only requirement, so the encryption allowance never applies here.
/// There is no change detection: the caller names the path, reveal
/// restores that path. The CLI requires at least one path; there is no
/// bare whole-manifest form.
///
/// A tracked directory reveals as one staged tree: phase 1 decrypts and
/// strictly validates the complete archive in memory, and refuses (exit
/// 43) when the destination root or any archived file path is tracked in
/// git. Phase 2 stages the extraction beneath a fresh sibling directory
/// and publishes it with one same-volume rename. The destination must
/// not exist (exit 71). Any validation, decryption, or staging failure
/// removes staging debris and leaves the destination untouched.
///
/// Tracked paths are repo-relative (relative to `repo_root`) and are
/// validated before any use, so a malicious committed tracked.json cannot
/// make reveal write attacker-chosen plaintext to an arbitrary path outside
/// the repository.
pub fn cmd_reveal(
    repo_root: &Path,
    email: &str,
    remote_name: &str,
    key_store: &Path,
    files: Vec<String>,
) -> Result<()> {
    // The revealed principal and public key must come from the ring that
    // trust verification returned, not from a later re-read of the file.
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

    // The working set. Reveal covers exactly the named paths: each is
    // resolved with the plaintext-absent rule, and must already be tracked.
    // No change detection.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut scoped: Vec<(PathBuf, TrackedKind)> = Vec::new();
    for file in &files {
        let relative = resolve_repo_relative_input(
            repo_root,
            file,
            PathResolveMode::LexicalStripValidateRelative,
            "reveal",
        )?;
        let Some(kind) = tracked.kind_of(&relative) else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "refusing to reveal: {} is not a tracked path in .git-veil/tracked.json. \
                      Track it with git-veil add-file first. Error code 71.",
                    relative.to_string_lossy()
                ),
            ));
        };
        if seen.insert(relative.clone()) {
            scoped.push((relative, kind));
        }
    }

    if scoped.is_empty() {
        anyhow::bail!("reveal requires at least one file name");
    }

    // Two-phase, all-or-nothing reveal (compute-then-commit). Phase 1
    // verifies every tracked path's ciphertext exists and decrypts all of
    // them into memory; directory archives are additionally validated in
    // full. Any failure, a missing ciphertext or a key error, aborts with
    // nothing changed on disk. There is no mixed state where some paths are
    // revealed and others remain hidden. Secrets are small config-scale
    // files (and directory archives bounded by the archive resource limits),
    // so holding every plaintext in memory is acceptable. Reveal is not a
    // bulk-restoration path.
    let mut prepared: Vec<Prepared> = Vec::new();
    for (file, kind) in &scoped {
        validate_tracked_path(file)
            .with_context(|| format!("Refusing unsafe tracked path: {}", file.display()))?;

        match kind {
            TrackedKind::File => {
                // Lstat gate. Writing the plaintext through a committed symlink
                // would corrupt the link target outside the repo or silently
                // replace the link. Refuse for consistency with the read gates.
                ensure_regular_file(repo_root, file)?;

                // Tracked-plaintext gate (exit 43, docs/src/design.md "Ignore safety"
                // gate 4). A plaintext tracked in git is ordinary repository
                // content, not a secret. Overwriting it from committed ciphertext
                // is the reveal-clobber channel: a repo writer nominates a source
                // file in the unsigned tracked.json and commits payload ciphertext
                // encrypted to the public ring keys. The victim's reveal would
                // overwrite the source file for the CI to execute.
                ensure_not_tracked_in_git(repo_root, file)?;

                // Compute encrypted path
                let encrypted_path = encrypted_path_for(repo_root, file);

                // Defence in depth: the ciphertext must stay inside the repository
                // root, beside its plaintext
                ensure_ciphertext_beside_plaintext(repo_root, file, &encrypted_path)?;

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

                prepared.push(Prepared::File {
                    file: file.clone(),
                    plaintext,
                });
            }
            TrackedKind::Directory => {
                // Symlink-ancestor gate for the destination: a symlinked
                // prefix must not make a staged extraction land outside the
                // repository. The destination itself may be absent.
                ensure_directory_destination_repo_path(repo_root, file)?;

                // Compute encrypted path: the sibling <directory>.secret
                let encrypted_path = encrypted_path_for(repo_root, file);

                // Defence in depth: the ciphertext must stay inside the repository
                // root, beside its plaintext
                ensure_ciphertext_beside_plaintext(repo_root, file, &encrypted_path)?;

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

                // Validate the complete archive before any destination write:
                // malformed or unsupported structure exits 74, unsafe names
                // exit 71, resource limits exit 70.
                let archive = parse_directory_archive(&plaintext)?;

                // Tracked-destination gate (exit 43): the destination root
                // and every archived file path must be absent from the git
                // index. Overwriting committed repository content from
                // attacker-nominated ciphertext is the reveal-clobber
                // channel.
                let mut candidates: Vec<PathBuf> = vec![file.clone()];
                candidates.extend(archive.file_paths().into_iter().map(|path| file.join(path)));
                ensure_none_tracked_in_git(repo_root, &candidates)?;

                prepared.push(Prepared::Directory {
                    file: file.clone(),
                    archive,
                });
            }
        }
    }

    let mut written: Vec<&Prepared> = Vec::new();
    let mut first_error: Option<anyhow::Error> = None;
    for item in &prepared {
        let outcome = match item {
            Prepared::File { file, plaintext } => {
                if let Some(parent) = file.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(repo_root.join(parent))?;
                    }
                }
                write_atomic(&repo_root.join(file), plaintext)
                    .with_context(|| format!("Failed to write decrypted file: {}", file.display()))
            }
            Prepared::Directory { file, archive } => {
                let destination = repo_root.join(file);
                extract_staged(archive, &destination)
                    .with_context(|| format!("Failed to reveal directory: {}", file.display()))
            }
        };
        match outcome {
            Ok(()) => {
                written.push(item);
                match item {
                    Prepared::File { file, .. } => println!("Decrypted: {}", file.display()),
                    Prepared::Directory { file, .. } => println!("Decrypted: {}", file.display()),
                }
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    if let Some(err) = first_error {
        return Err(err.context(format!(
            "reveal failed: {} of {} plaintexts written",
            written.len(),
            prepared.len()
        )));
    }

    println!("files revealed");
    Ok(())
}
