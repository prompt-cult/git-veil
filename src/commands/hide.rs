use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::age_crypto::X25519PublicKey;
use crate::allowance::AllowanceStore;
use crate::commands::add_file::is_gitignored;
use crate::commands::rotate::index_state;
use crate::directory_archive::{
    pack_directory_with_files, remove_empty_directories, verify_no_unpacked_remainder,
};
use crate::exit_codes::{coded, ExitCode};
use crate::fs_atomic::write_atomic;
use crate::tracked_files::{
    ensure_regular_file, get_git_config_email, resolve_repo_relative_input, validate_tracked_path,
    PathResolveMode, TrackedKind,
};
use crate::{
    encrypt_to_x25519_public_keys, parse_x25519_public_key, verify_keyring_against_trust,
    TrackedFiles,
};

/// One prepared hide result: a validated ciphertext held in memory before
/// any disk write (phase 1), plus the shredding contract phase 3 needs.
#[derive(Debug)]
struct Prepared {
    /// The repo-relative tracked path.
    file: PathBuf,
    /// The manifest kind of the tracked path.
    kind: TrackedKind,
    /// The sibling `<name>.secret` ciphertext path.
    encrypted_path: PathBuf,
    /// The ciphertext bytes, encrypted to every keyring public key.
    ciphertext: Vec<u8>,
    /// For directory secrets, the repo-tree-relative paths of exactly the
    /// file entries that were packed. Shredding applies to this set and
    /// nothing else.
    dir_files: Option<Vec<PathBuf>>,
}

/// Computes the ciphertext path for a tracked file under `repo_root`.
///
/// The ciphertext lives beside the plaintext, named after git-secret's
/// convention: the full original file name plus ".secret" (notes becomes
/// notes.secret, a.tar.gz becomes a.tar.gz.secret, .env becomes
/// .env.secret, sub/dir/x becomes sub/dir/x.secret). Shared by hide,
/// reveal, cat, changes and rotate so the sides cannot drift apart.
pub(crate) fn encrypted_path_for(repo_root: &Path, file: &Path) -> PathBuf {
    repo_root.join(file).with_file_name(format!(
        "{}.secret",
        file.file_name().unwrap_or_default().to_string_lossy()
    ))
}

/// Defence in depth: the ciphertext must stay inside the repository
/// root, exactly beside its plaintext, as `<plaintext>.secret`. Call this
/// after computing the ciphertext path with `encrypted_path_for`. Never
/// re-invent per-call-site path math.
pub(crate) fn ensure_ciphertext_beside_plaintext(
    repo_root: &Path,
    file: &Path,
    encrypted_path: &Path,
) -> Result<()> {
    let relative_ciphertext = file.with_file_name(format!(
        "{}.secret",
        file.file_name().unwrap_or_default().to_string_lossy()
    ));
    let expected_path = repo_root.join(&relative_ciphertext);
    if encrypted_path != expected_path {
        anyhow::bail!(
            "Encrypted path escaped the repository root: {}",
            encrypted_path.display()
        );
    }
    crate::tracked_files::ensure_regular_repo_path(repo_root, &relative_ciphertext, true)
}

/// Encrypts tracked files and directories to all keys in the keyring.
///
/// `files` names the working set: hide covers exactly the named paths.
/// Each is resolved the way add resolves paths (canonicalise,
/// repo-relative, validated), and must already be tracked, with the kind
/// recorded in the manifest - an unknown, untracked, or kind-mismatched
/// name refuses with the path-safety code (71). The gates below then apply
/// to that set only. There is no change detection: the caller names the
/// path, the gate checks that path. The CLI requires at least one path;
/// the whole-manifest pass is rotate, the ring-change ceremony.
///
/// A directory hides as one secret: phase 1 walks and validates the tree,
/// enforces the entry and uncompressed-size limits, packs the
/// deterministic tar.gz archive, and encrypts it in memory before any
/// disk write (the archive core refuses symlinks, hard links, and
/// non-regular files with exit 71). Phase 2 writes the one sibling
/// `<directory>.secret` atomically. Phase 3 shreds exactly the packed
/// file set, then removes empty directories; files that appeared after
/// packing are never deleted, and an unexplained remainder fails the
/// command. Every scoped hide of an on-disk directory requires
/// directory-specific allowance, even when its ciphertext is established:
/// a manifest kind flip must not be able to reuse file consent to
/// exfiltrate a tree.
///
/// Tracked paths are repo-relative (relative to `repo_root`) and are
/// validated before any use, so a malicious committed tracked.json cannot
/// make hide read or write outside the repository.
pub fn cmd_hide(
    repo_root: &Path,
    remote_name: &str,
    key_store: &Path,
    keep_plaintext: bool,
    files: Vec<String>,
) -> Result<()> {
    let keep_plaintext = should_keep_plaintext(
        keep_plaintext,
        std::env::var("GIT_VEIL_KEEP_PLAINTEXT").ok().as_deref(),
    );

    // Verify the keyring signature first. The same call yields the repo id
    // and the pin fingerprint the allowance gate keys on, plus the keyring
    // hide encrypts with.
    let (repo_id, pin_fingerprint, keyring) =
        verify_keyring_against_trust(repo_root, remote_name, key_store)?;

    if keyring.entries.is_empty() {
        anyhow::bail!("no keys in the keyring. Add a collaborator first.");
    }

    // Parse all X25519 public key encodings
    let public_keys: Vec<X25519PublicKey> = keyring
        .entries
        .iter()
        .map(|e| parse_x25519_public_key(&e.public_key))
        .collect::<Result<Vec<_>>>()?;

    // Load tracked files
    let tracked_path = repo_root.join(".git-veil/tracked.json");
    let tracked = TrackedFiles::load(&tracked_path)?;

    // The working set. Hide covers exactly the named paths: each is
    // resolved like add resolves paths, and must already be tracked, with
    // its manifest kind (file or directory). No change detection.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut scoped: Vec<(PathBuf, TrackedKind)> = Vec::new();
    for file in &files {
        let relative = resolve_repo_relative_input(
            repo_root,
            file,
            PathResolveMode::CanonicaliseRequireExists,
            "hide",
        )?;
        let Some(kind) = tracked.kind_of(&relative) else {
            return Err(coded(
                ExitCode::UnsafePath,
                format!(
                    "refusing to hide: {} is not a tracked path in .git-veil/tracked.json. \
                     Track it with git-veil add first. Error code 71.",
                    relative.to_string_lossy()
                ),
            ));
        };
        if seen.insert(relative.clone()) {
            scoped.push((relative, kind));
        }
    }

    // The git index classifies the working set: which tracked paths
    // already have a committed ciphertext (established, so the allowance
    // gate skips them), and which committed ciphertexts are orphans. Hide
    // runs no orphan refusal; rotate refuses on them. See index_state.
    let (established, _orphans) = index_state(repo_root, &tracked)?;

    // Encryption-allowance gate (exit 72, see "Allowance" in
    // docs/src/design.md). tracked.json is committed and unsigned, so a repo
    // writer can nominate a path. A tracked path with a plaintext on disk,
    // no committed ciphertext in the index and no allowance on this machine
    // is exactly a nominated first-encrypt: encrypting it would write the
    // plaintext's contents into a committed ciphertext to every keyring
    // member, including the attacker's, silently when the plaintext is
    // gitignored. The allowance record lives in the key store, outside any
    // repo writer's reach, keyed to this machine's trust pin and this git
    // user. Re-encryption of an established ciphertext needs no allowance.
    let mut unintended: Vec<String> = Vec::new();
    let mut principal: Option<String> = None;
    for (file, kind) in &scoped {
        // Only paths that have a plaintext can be first-encrypted. A path
        // whose plaintext is absent has nothing to exfiltrate. A name
        // resolved a moment ago, so this is the between-resolve-and-read
        // window only; the read in phase 1 would fail anyway.
        if !repo_root.join(file).exists() {
            continue;
        }
        // File secrets skip the gate once a committed ciphertext is
        // established. Directory secrets never skip: every scoped hide of
        // an on-disk directory requires directory-specific allowance, even
        // when its ciphertext is established, so a manifest kind flip
        // cannot reuse file consent to exfiltrate a tree.
        if *kind == TrackedKind::File && established.contains(file) {
            continue;
        }
        // The principal is resolved lazily, and only when the gate has a
        // candidate path, so a repo without user.email set keeps hiding
        // established ciphertexts.
        if principal.is_none() {
            principal = Some(get_git_config_email(repo_root).context(
                "hide checks the encryption allowance for this machine, which needs your git config user.email",
            )?);
        }
        if !AllowanceStore::contains(
            key_store,
            &repo_id,
            &pin_fingerprint,
            principal.as_ref().expect("principal was just resolved"),
            file,
        ) {
            unintended.push(file.to_string_lossy().to_string());
        }
    }
    if !unintended.is_empty() {
        return Err(coded(
            ExitCode::UnintendedEncryption,
            format!(
                "refusing to hide: paths are tracked but were never allowed for encryption on \
                 this machine. tracked.json may have been modified by someone else. Allow the \
                 paths deliberately if the tracking is wanted. Error code 72. \
                 The offending tracked paths:\n  {}",
                unintended.join("\n  ")
            ),
        ));
    }

    if scoped.is_empty() {
        anyhow::bail!("hide requires at least one file name");
    }

    // Ciphertext-ignored gate. A `.secret` swallowed by a broad ignore rule,
    // such as a parent directory like `.tmp/`, would silently never reach
    // the repository. Add succeeded, but the ciphertext is untrackable.
    // Refuse outright before encrypting anything (exit code 40).
    let mut ignored_secrets: Vec<String> = Vec::new();
    for (file, _kind) in &scoped {
        let secret_relative = format!("{}.secret", file.to_string_lossy());
        if is_gitignored(repo_root, &secret_relative)? {
            ignored_secrets.push(secret_relative);
        }
    }
    if !ignored_secrets.is_empty() {
        return Err(coded(
            ExitCode::CiphertextIgnored,
            "refusing to hide: ciphertext paths are git-ignored with error code 40 so they would never reach the repository. Fix .gitignore first. See the ignore safety documentation"
                .to_string(),
        ));
    }

    // Plaintext-leak warning. The plaintext's only protection is its
    // .gitignore entry, and add only guarantees it at add time. A rename
    // or .gitignore edit can drift it. A blind `git add -A` would then
    // commit the plaintext. Warning only (error code 41). Hide proceeds.
    for (file, _kind) in &scoped {
        let relative_str = file.to_string_lossy();
        if repo_root.join(file).exists() && !is_gitignored(repo_root, &relative_str)? {
            eprintln!(
                "warning: the tracked plaintext is not git-ignored with error code 41. A blind add of every file would commit it: {}",
                relative_str
            );
        }
    }

    // Two-phase, all-or-nothing hide (compute-then-commit). Phase 1 reads
    // and validates every named plaintext and encrypts every path (file or
    // packed directory archive) to the full public key set, holding all
    // ciphertexts in memory. Any failure here aborts with nothing changed
    // on disk. There is no mixed state where some paths are hidden and
    // others remain plaintext. Secrets are small config-scale files (and
    // directory archives bounded by the archive resource limits), so
    // holding every ciphertext in memory is acceptable. Hide is not a
    // bulk-archival path.
    //
    // A named path resolved, so its plaintext existed moments ago. A
    // plaintext that vanished in between fails the read below, which is
    // the all-or-nothing contract doing its job.
    let mut prepared: Vec<Prepared> = Vec::new();
    for (file, kind) in &scoped {
        validate_tracked_path(file)
            .with_context(|| format!("Refusing unsafe tracked path: {}", file.display()))?;

        match kind {
            TrackedKind::File => {
                // Lstat gate. A committed tracked.json can name a committed
                // symlink pointing outside the repo. Reading through it
                // would exfiltrate the link target into the ciphertext
                // written back to the repo.
                ensure_regular_file(repo_root, file)?;

                // Read plaintext
                let plaintext = fs::read(repo_root.join(file))
                    .with_context(|| format!("Failed to read file: {}", file.display()))?;

                // Encrypt to every key in the keyring. The collaboration
                // promise is that any collaborator can reveal, so the one
                // ciphertext carries a stanza per public key.
                let ciphertext = encrypt_to_x25519_public_keys(&plaintext, &public_keys)?;

                // Compute encrypted path
                let encrypted_path = encrypted_path_for(repo_root, file);

                // Defence in depth: the ciphertext must stay inside the
                // repository root, beside its plaintext
                ensure_ciphertext_beside_plaintext(repo_root, file, &encrypted_path)?;

                prepared.push(Prepared {
                    file: file.clone(),
                    kind: *kind,
                    encrypted_path,
                    ciphertext,
                    dir_files: None,
                });
            }
            TrackedKind::Directory => {
                // Walk, validate, enforce the entry and uncompressed-size
                // limits, and pack the deterministic tar.gz in memory. A
                // symlink, hard link, special file, unsafe path, or
                // over-limit tree refuses here, before any disk write.
                let (archive_bytes, packed_files) =
                    pack_directory_with_files(&repo_root.join(file))?;

                // Encrypt the archive bytes to every key in the keyring.
                let ciphertext = encrypt_to_x25519_public_keys(&archive_bytes, &public_keys)?;

                // Compute encrypted path: the sibling <directory>.secret.
                let encrypted_path = encrypted_path_for(repo_root, file);

                // Defence in depth: the ciphertext must stay inside the
                // repository root, beside its plaintext.
                ensure_ciphertext_beside_plaintext(repo_root, file, &encrypted_path)?;

                prepared.push(Prepared {
                    file: file.clone(),
                    kind: *kind,
                    encrypted_path,
                    ciphertext,
                    dir_files: Some(packed_files),
                });
            }
        }
    }

    let mut written: Vec<&Prepared> = Vec::new();
    let mut first_error: Option<anyhow::Error> = None;
    for item in &prepared {
        if let Some(parent) = item.encrypted_path.parent() {
            fs::create_dir_all(parent)?;
        }
        match write_atomic(&item.encrypted_path, &item.ciphertext).with_context(|| {
            format!(
                "Failed to write encrypted file: {}",
                item.encrypted_path.display()
            )
        }) {
            Ok(()) => {
                written.push(item);
                println!("Encrypted: {}", item.file.display());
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
            "hide failed: {} of {} ciphertexts written",
            written.len(),
            prepared.len()
        )));
    }

    // Best-effort shredding is the default (docs/src/design.md "Plaintext
    // lifecycle"). The ciphertexts are all durably written before any
    // plaintext is shredded. --keep-plaintext and its environment variable
    // opt out. At worst both copies exist, never neither. Shredding does not
    // guarantee physical erasure on SSDs or copy-on-write storage. A
    // directory shreds exactly the packed file set, then removes empty
    // directories; a file that appeared after packing is never deleted.
    if !keep_plaintext {
        for item in &prepared {
            match item.kind {
                TrackedKind::File => {
                    let plaintext_path = repo_root.join(&item.file);
                    crate::uu_shred::shred_file(&plaintext_path).with_context(|| {
                        format!("Failed to shred plaintext: {}", plaintext_path.display())
                    })?;
                    println!("Shredded plaintext: {}", item.file.display());
                }
                TrackedKind::Directory => {
                    let root = repo_root.join(&item.file);
                    let packed = item
                        .dir_files
                        .as_ref()
                        .expect("directory secrets carry their packed file set");
                    // Nothing may remain that was not packed: a file that
                    // appeared after packing must never be deleted, and an
                    // unexplained remainder fails rather than silently
                    // claiming the tree is gone.
                    verify_no_unpacked_remainder(&root, packed)?;
                    for relative in packed {
                        let path = root.join(relative);
                        crate::uu_shred::shred_file(&path).with_context(|| {
                            format!("Failed to shred packed file: {}", path.display())
                        })?;
                    }
                    remove_empty_directories(&root)?;
                    println!("Shredded plaintext: {}", item.file.display());
                }
            }
        }
    } else {
        for item in &prepared {
            println!("Kept plaintext: {}", item.file.display());
        }
    }

    println!("files hidden");
    Ok(())
}

fn should_keep_plaintext(flag: bool, environment_value: Option<&str>) -> bool {
    flag || environment_value.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::should_keep_plaintext;

    #[test]
    fn keep_plaintext_flag_and_environment_share_truthy_rules() {
        assert!(should_keep_plaintext(true, None));
        for value in ["1", "true", "TRUE", " yes "] {
            assert!(should_keep_plaintext(false, Some(value)), "{value:?}");
        }
        for value in ["", "0", "no", "on"] {
            assert!(!should_keep_plaintext(false, Some(value)), "{value:?}");
        }
        assert!(should_keep_plaintext(true, Some("0")));
    }
}
