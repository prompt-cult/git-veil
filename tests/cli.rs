//! CLI integration tests for the age + Ed25519 crypto stack.
//!
//! These tests exercise the full command pipeline (init -> trust -> add-key ->
//! add-file -> hide -> reveal/cat/changes -> remove-key -> verify-keys -> clean)
//! using temporary git repositories and in-memory X25519 private keys and
//! Ed25519 signing keys. No PGP, no external key servers, no passphrases.

use age::secrecy::ExposeSecret;
use clap::Parser as _;
use git_veil::cli::{Cli, Commands};
use git_veil::{
    cmd_add_file, cmd_add_file_with_force, cmd_add_key, cmd_allow, cmd_cat, cmd_changes, cmd_clean,
    cmd_export_archive, cmd_forget, cmd_hide, cmd_import, cmd_init, cmd_list_keys, cmd_remove_file,
    cmd_remove_key, cmd_repo_id, cmd_reveal, cmd_verify_keys, cmd_whoami,
    decrypt_with_x25519_private_key, derive_repo_id, encrypt_to_x25519_public_keys, exit_code_of,
    export_public_key, generate_signing_keypair, generate_x25519_private_key, get_remote_push_url,
    parse_directory_archive, parse_x25519_public_key, x25519_public_key_encoding, AllowanceStore,
    ExitCode, Keyring, TrackedFiles, TrackedKind, TrustPinStore, TrustStore,
};
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Test harness helpers
// ---------------------------------------------------------------------------

/// Unique scratch directory per test, cleaned up on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("git-veil-test-{}-{}-{}", label, pid, counter));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Initialises a git repo with a remote so `derive_repo_id` works.
fn init_git_repo(dir: &Path) {
    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(["init", "--quiet"])
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");

    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(["config", "user.email", "owner@example.com"])
        .status()
        .expect("git config user.email");
    assert!(status.success());

    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(["config", "user.name", "Test Owner"])
        .status()
        .expect("git config user.name");
    assert!(status.success());

    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(["remote", "add", "origin", "git@github.com:owner/fara.git"])
        .status()
        .expect("git remote add");
    assert!(status.success());
}

/// A complete test fixture: git repo, key store, owner X25519 private key, owner signing key.
struct TestRepo {
    repo: TempDir,
    key_store: TempDir,
    _owner_identity: age::x25519::Identity,
    owner_recipient: String,
    _owner_signing_key: ed25519_dalek::SigningKey,
    _owner_verifying_key_hex: String,
}

impl TestRepo {
    /// Creates a git repo, key store, generates owner keys, writes the signing
    /// key file, runs init + trust.
    fn new(label: &str) -> Self {
        let repo = TempDir::new(label);
        let key_store = TempDir::new(&format!("{}-keys", label));

        init_git_repo(&repo.path);

        let owner_identity = generate_x25519_private_key();
        let owner_recipient = x25519_public_key_encoding(&owner_identity);

        let (owner_signing_key, owner_verifying_key_hex) = generate_signing_keypair();

        let identity_file = repo.join("owner.age");
        fs::write(
            &identity_file,
            format!("{}\n", owner_identity.to_string().expose_secret()),
        )
        .expect("write identity file");

        // The committed owner.verifying: verifying key hex on line 1, the
        // owner's X25519 public key encoding on line 2. trust proves
        // possession of the matching seed and pins the key.
        fs::write(
            key_store.join("signing-keys.txt"),
            format!("{}\n", hex::encode(owner_signing_key.to_bytes())),
        )
        .expect("write signing-keys.txt");

        // The owner verifying key file lives outside the repository, in
        // the key store; init copies it into .git-veil/ and pins.
        fs::write(
            key_store.join("owner.verifying"),
            format!("{}\n{}\n", owner_verifying_key_hex, owner_recipient),
        )
        .expect("write owner.verifying");

        cmd_init(
            &repo.path,
            &key_store.join("owner.verifying"),
            "origin",
            &key_store.path,
            false,
            false,
        )
        .expect("init copies the owner key in and pins");

        cmd_import(&repo.path, &["owner.age".to_string()], &key_store.path)
            .expect("import owner identity");

        Self {
            repo,
            key_store,
            _owner_identity: owner_identity,
            owner_recipient,
            _owner_signing_key: owner_signing_key,
            _owner_verifying_key_hex: owner_verifying_key_hex,
        }
    }

    /// Generates a collaborator key and runs add-key to add them to the
    /// keyring, passing the literal X25519 public key encoding.
    fn add_collaborator(&self, email: &str) -> (age::x25519::Identity, String) {
        let collab_identity = generate_x25519_private_key();
        let collab_recipient = x25519_public_key_encoding(&collab_identity);

        cmd_add_key(
            &self.repo.path,
            email,
            &collab_recipient,
            "origin",
            &self.key_store.path,
            None,
        )
        .expect("add-key");

        (collab_identity, collab_recipient)
    }

    /// Imports a collaborator's X25519 private key into the key store (for
    /// reveal).
    fn import_identity(&self, identity: &age::x25519::Identity, filename: &str) {
        let path = self.repo.join(filename);
        fs::write(&path, format!("{}\n", identity.to_string().expose_secret()))
            .expect("write identity file");
        cmd_import(
            &self.repo.path,
            &[filename.to_string()],
            &self.key_store.path,
        )
        .expect("import identity");
    }

    /// Creates a plaintext file and tracks it.
    fn add_file(&self, name: &str, content: &[u8]) {
        let path = self.repo.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&path, content).expect("write plaintext file");
        cmd_add_file(
            &self.repo.path,
            vec![name.to_string()],
            "origin",
            &self.key_store.path,
        )
        .expect("add-file");
    }

    /// The tracked file names, as the required-form hide and reveal calls
    /// name them. Tests that act on the whole tracked set name the whole
    /// tracked set explicitly: the bare form is gone (issue 50).
    fn tracked_names(&self) -> Vec<String> {
        TrackedFiles::load(&self.repo.path.join(".git-veil/tracked.json"))
            .unwrap()
            .paths()
            .map(|p| p.to_string_lossy().to_string())
            .collect()
    }
}

/// Runs the built binary inside the fixture's repository with the
/// fixture's key store. Use this whenever a test must assert on separated
/// stdout/stderr streams: in-process command calls print to the test
/// process's own streams, which the harness captures.
fn run_cli(fixture: &TestRepo, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
        .args(args)
        .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
        .env("GIT_VEIL_HOME", &fixture.key_store.path)
        .current_dir(&fixture.repo.path)
        .output()
        .expect("run git-veil")
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

#[test]
fn test_init_creates_state() {
    let repo = TempDir::new("init");
    let key_store = TempDir::new("init-ks");
    init_git_repo(&repo.path);

    let (_signing_key, verifying_hex) = generate_signing_keypair();
    fs::write(
        key_store.join("owner.verifying"),
        format!("{}\n", verifying_hex),
    )
    .unwrap();
    fs::write(
        key_store.join("signing-keys.txt"),
        format!("{}\n", hex::encode(_signing_key.to_bytes())),
    )
    .unwrap();

    cmd_init(
        &repo.path,
        &key_store.join("owner.verifying"),
        "origin",
        &key_store.path,
        false,
        false,
    )
    .expect("init");

    assert!(repo.join(".git-veil").is_dir());
    assert!(repo.join(".git-veil/keyring").exists());
    assert!(repo.join(".git-veil/trust.json").exists());
    assert!(repo.join(".git-veil/tracked.json").exists());
    assert!(
        repo.join(".git-veil/owner.verifying").exists(),
        "init copies the owner verifying key into the state directory"
    );

    let keyring_text = fs::read_to_string(repo.join(".git-veil/keyring")).unwrap();
    let keyring = Keyring::parse(&keyring_text).expect("parse keyring");
    assert!(keyring.entries.is_empty());
}

#[test]
fn test_init_refuses_reinit_with_trust() {
    let repo = TempDir::new("reinit");
    let key_store = TempDir::new("reinit-ks");
    init_git_repo(&repo.path);

    let (signing_key, verifying_hex) = generate_signing_keypair();
    fs::write(
        key_store.join("owner.verifying"),
        format!("{}\n", verifying_hex),
    )
    .unwrap();
    fs::write(
        key_store.join("signing-keys.txt"),
        format!("{}\n", hex::encode(signing_key.to_bytes())),
    )
    .unwrap();

    cmd_init(
        &repo.path,
        &key_store.join("owner.verifying"),
        "origin",
        &key_store.path,
        false,
        false,
    )
    .expect("first init");

    let mut trust = TrustStore::new();
    trust.set_owner_fingerprint("test+user@github.com".to_string(), "abc123".to_string());
    trust
        .save_to_file(&repo.join(".git-veil/trust.json"))
        .unwrap();

    let result = cmd_init(
        &repo.path,
        &key_store.join("owner.verifying"),
        "origin",
        &key_store.path,
        false,
        false,
    );
    assert!(result.is_err(), "re-init with trust should fail");
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("already initialized"));
}

// ---------------------------------------------------------------------------
// add-key + verify-keys
// ---------------------------------------------------------------------------

#[test]
fn test_add_key_adds_collaborator() {
    let fixture = TestRepo::new("add-key");

    let (_, recipient) = fixture.add_collaborator("alice@example.com");

    let keyring_text = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();
    let keyring = Keyring::parse(&keyring_text).expect("parse keyring");
    assert_eq!(keyring.entries.len(), 1);
    assert_eq!(keyring.entries[0].email, "alice@example.com");
    assert_eq!(keyring.entries[0].public_key, recipient);
    assert!(keyring.signature.is_some(), "keyring should be signed");
}

#[test]
fn test_add_key_duplicate_label_refuses_with_code_73() {
    let fixture = TestRepo::new("add-key-dup");

    let (_, first_recipient) = fixture.add_collaborator("alice@example.com");

    let attacker_identity = generate_x25519_private_key();
    let attacker_recipient = x25519_public_key_encoding(&attacker_identity);

    // Same label, different key: refused, exit 73.
    let err = cmd_add_key(
        &fixture.repo.path,
        "alice@example.com",
        &attacker_recipient,
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect_err("add-key must refuse an existing label");
    assert_eq!(
        exit_code_of(&err),
        ExitCode::DuplicatePrincipalLabel as i32,
        "the refusal exits with the documented duplicate-label code"
    );
    let message = format!("{:#}", err);
    assert!(
        message.contains("never replaces a key"),
        "the refusal states the rule: {message}"
    );
    assert!(
        message.contains("remove-key"),
        "the refusal names the lost-key remedy: {message}"
    );

    // Case-insensitive label match is refused too.
    let err = cmd_add_key(
        &fixture.repo.path,
        "ALICE@EXAMPLE.COM",
        &attacker_recipient,
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect_err("label matching is case-insensitive");
    assert_eq!(exit_code_of(&err), ExitCode::DuplicatePrincipalLabel as i32);

    // The keyring is untouched: one entry, the original key.
    let keyring_text = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();
    let keyring = Keyring::parse(&keyring_text).expect("parse keyring");
    assert_eq!(keyring.entries.len(), 1);
    assert_eq!(keyring.entries[0].public_key, first_recipient);
}

#[test]
fn test_add_key_canary_encrypts_before_signing() {
    let fixture = TestRepo::new("add-key-canary");

    let result = cmd_add_key(
        &fixture.repo.path,
        "bob@example.com",
        "not-a-valid-recipient",
        "origin",
        &fixture.key_store.path,
        None,
    );
    assert!(result.is_err(), "add-key with bad key should fail");
}

#[test]
fn test_add_key_with_literal_key_succeeds() {
    let fixture = TestRepo::new("add-key-literal");

    let identity = generate_x25519_private_key();
    let recipient = x25519_public_key_encoding(&identity);
    cmd_add_key(
        &fixture.repo.path,
        "carol@example.com",
        &recipient,
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect("add-key with a literal key");

    let keyring_text = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();
    let keyring = Keyring::parse(&keyring_text).expect("parse keyring");
    assert_eq!(keyring.entries.len(), 1);
    assert_eq!(keyring.entries[0].email, "carol@example.com");
    assert_eq!(keyring.entries[0].public_key, recipient);
    assert!(keyring.signature.is_some(), "keyring should be signed");
}

#[test]
fn test_add_key_with_path_argument_refuses() {
    let fixture = TestRepo::new("add-key-path");

    let err = cmd_add_key(
        &fixture.repo.path,
        "alice@example.com",
        "alice.pub",
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect_err("add-key with a path-shaped argument must refuse");
    assert_eq!(
        exit_code_of(&err),
        ExitCode::KeyParseFailure as i32,
        "the refusal exits with the documented key-parse code"
    );
    let message = format!("{:#}", err);
    assert!(
        message.contains("not a valid X25519 public key encoding"),
        "the refusal names the key requirement: {message}"
    );
    assert!(
        message.contains("Paste the bech32 public key"),
        "the refusal states the remedy: {message}"
    );
    let keyring_text = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();
    assert!(
        !keyring_text.contains("alice@example.com"),
        "keyring unchanged on refusal"
    );
}

#[test]
fn test_add_key_with_malformed_key_refuses() {
    let fixture = TestRepo::new("add-key-malformed");

    let err = cmd_add_key(
        &fixture.repo.path,
        "bob@example.com",
        "definitely-not-a-key",
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect_err("add-key with a malformed key must refuse");
    assert_eq!(
        exit_code_of(&err),
        ExitCode::KeyParseFailure as i32,
        "the refusal exits with the documented key-parse code"
    );
    let message = format!("{:#}", err);
    assert!(
        message.contains("not a valid X25519 public key encoding"),
        "the refusal names the key requirement: {message}"
    );
}

#[test]
fn test_verify_keys_succeeds_after_add_key() {
    let fixture = TestRepo::new("verify");

    fixture.add_collaborator("alice@example.com");

    cmd_verify_keys(&fixture.repo.path, "origin", &fixture.key_store.path)
        .expect("verify-keys should succeed");
}

/// Success is silence: exit 0 and no stdout output at all. Binary-driven
/// so an accidental banner would fail the stream assertion.
#[test]
fn test_verify_keys_binary_is_silent_on_success() {
    let fixture = TestRepo::new("verify-silent");

    fixture.add_collaborator("alice@example.com");

    let output = run_cli(&fixture, &["verify-keys"]);
    assert!(
        output.status.success(),
        "verify-keys failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("verify-keys stdout is utf8");
    assert!(
        stdout.is_empty(),
        "a successful verification prints nothing: {stdout}"
    );
}

#[test]
fn test_verify_keys_fails_without_trust() {
    let repo = TempDir::new("verify-no-trust");
    let init_store = TempDir::new("verify-no-trust-init-ks");
    let key_store = TempDir::new("verify-no-trust-keys");
    init_git_repo(&repo.path);

    // Trust state is established from one key store; verify-keys runs
    // against an empty store and fails closed without the pin.
    let (signing_key, verifying_hex) = generate_signing_keypair();
    fs::write(
        init_store.join("owner.verifying"),
        format!("{}\n", verifying_hex),
    )
    .unwrap();
    fs::write(
        init_store.join("signing-keys.txt"),
        format!("{}\n", hex::encode(signing_key.to_bytes())),
    )
    .unwrap();
    cmd_init(
        &repo.path,
        &init_store.join("owner.verifying"),
        "origin",
        &init_store.path,
        false,
        false,
    )
    .expect("init");

    let result = cmd_verify_keys(&repo.path, "origin", &key_store.path);
    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// add-file + list + remove-file
// ---------------------------------------------------------------------------

#[test]
fn test_tips_is_a_global_opt_in_flag() {
    let cli = Cli::try_parse_from(["git-veil", "--tips", "repo-id"]).expect("--tips parses");
    assert!(cli.tips);
}

#[cfg(unix)]
#[test]
fn test_failed_add_file_leaves_no_allowance() {
    let fixture = TestRepo::new("failed-add-file-allowance");

    fs::write(fixture.repo.join("good.txt"), b"good\n").unwrap();
    let repo_id =
        derive_repo_id(&get_remote_push_url(&fixture.repo.path, "origin").unwrap()).unwrap();
    let pin = TrustPinStore::read_pin(&fixture.key_store.path, &repo_id)
        .unwrap()
        .unwrap();
    let principal = "owner@example.com";
    let good = PathBuf::from("good.txt");

    let result = cmd_add_file(
        &fixture.repo.path,
        vec!["good.txt".to_string(), "missing.txt".to_string()],
        "origin",
        &fixture.key_store.path,
    );
    assert!(result.is_err(), "a missing second path must refuse");

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(
        !tracked.contains(&good),
        "a failed add-file must not track the earlier path"
    );
    assert!(
        !AllowanceStore::contains(&fixture.key_store.path, &repo_id, &pin, principal, &good),
        "a failed add-file must not leave standing consent"
    );
}

#[test]
fn test_add_file_refuses_secret_suffix_unless_path_is_named_with_force() {
    let fixture = TestRepo::new("add-file-secret-suffix");
    fs::write(fixture.repo.join("fixture.secret"), b"already encrypted\n").unwrap();

    let error = cmd_add_file(
        &fixture.repo.path,
        vec!["fixture.secret".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err(".secret names are derived ciphertext names by default");
    let message = format!("{error:#}");
    assert!(message.contains("tracks the plaintext name"), "{message}");
    assert!(message.contains("--force fixture.secret"), "{message}");
    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(!tracked.contains(&PathBuf::from("fixture.secret")));

    cmd_add_file_with_force(
        &fixture.repo.path,
        vec![],
        vec!["fixture.secret".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("a named --force path explicitly opts into tracking a .secret plaintext");
    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(tracked.contains(&PathBuf::from("fixture.secret")));
}

#[test]
fn test_successful_add_file_records_allowance() {
    let fixture = TestRepo::new("successful-add-file-allowance");

    fs::write(fixture.repo.join(".env"), b"SECRET=value\n").unwrap();
    let repo_id =
        derive_repo_id(&get_remote_push_url(&fixture.repo.path, "origin").unwrap()).unwrap();
    let pin = TrustPinStore::read_pin(&fixture.key_store.path, &repo_id)
        .unwrap()
        .unwrap();
    let encrypted = PathBuf::from(".env");

    cmd_add_file(
        &fixture.repo.path,
        vec![".env".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file");

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(tracked.contains(&encrypted));
    assert!(
        AllowanceStore::contains(
            &fixture.key_store.path,
            &repo_id,
            &pin,
            "owner@example.com",
            &encrypted
        ),
        "a successful add-file must record the allowance"
    );
}

#[test]
fn test_add_file_and_list_files() {
    let fixture = TestRepo::new("add-file-list");

    fs::write(fixture.repo.join(".env"), "SECRET=hello\n").unwrap();
    cmd_add_file(
        &fixture.repo.path,
        vec![".env".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file .env");

    fs::write(fixture.repo.join("config.yml"), "key: value\n").unwrap();
    cmd_add_file(
        &fixture.repo.path,
        vec!["config.yml".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file config.yml");

    let tracked = TrackedFiles::load(&fixture.repo.join(".git-veil/tracked.json")).unwrap();
    assert_eq!(tracked.len(), 2);
    assert!(tracked.contains(&PathBuf::from(".env")));
    assert!(tracked.contains(&PathBuf::from("config.yml")));
}

/// `list` is pure unix: stdout is exactly one repo-relative tracked path
/// per line, no header, no bullets, so it pipes into xargs and while
/// read. Binary-driven so the streams are actually separated.
#[test]
fn test_list_binary_prints_one_path_per_line() {
    let fixture = TestRepo::new("list-binary");

    fixture.add_file(".env", b"SECRET=hello\n");
    fixture.add_file("config.yml", b"key: value\n");

    let output = run_cli(&fixture, &["list"]);
    assert!(
        output.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("list stdout is utf8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, vec![".env", "config.yml"], "one bare path per line");
    assert!(
        !stdout.contains("Tracked files:"),
        "no header in the bare listing: {stdout}"
    );
    assert!(
        !stdout.contains("  - "),
        "no bullets in the bare listing: {stdout}"
    );
}

/// An empty tracked set prints nothing on stdout; exit 0 is the only
/// statement that nothing is tracked.
#[test]
fn test_list_binary_silent_on_empty() {
    let fixture = TestRepo::new("list-empty");

    let output = run_cli(&fixture, &["list"]);
    assert!(
        output.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("list stdout is utf8");
    assert!(
        stdout.is_empty(),
        "an empty tracked set prints nothing: {stdout}"
    );
}

#[test]
fn test_remove_file_untracks_file() {
    let fixture = TestRepo::new("remove-file");

    fs::write(fixture.repo.join(".env"), "SECRET=hello\n").unwrap();
    cmd_add_file(
        &fixture.repo.path,
        vec![".env".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file");

    cmd_remove_file(&fixture.repo.path, vec![".env".to_string()], false).expect("remove-file");

    let tracked = TrackedFiles::load(&fixture.repo.join(".git-veil/tracked.json")).unwrap();
    assert!(tracked.is_empty());
}

// ---------------------------------------------------------------------------
// allow
// ---------------------------------------------------------------------------

#[test]
fn test_allow_parses_files_and_remote() {
    let cli = Cli::try_parse_from(["git-veil", "allow", ".env", "--git-remote", "upstream"])
        .expect("allow parses");
    match cli.command {
        Commands::Allow { files, remote } => {
            assert_eq!(files, vec![".env".to_string()]);
            assert_eq!(remote, "upstream");
        }
        _ => panic!("expected the Allow subcommand"),
    }
}

#[test]
fn test_allow_requires_a_file_argument() {
    let err = Cli::try_parse_from(["git-veil", "allow"]).unwrap_err();
    assert!(
        err.use_stderr(),
        "allow without files must be a usage error"
    );
}

#[test]
fn test_add_file_force_names_secret_path() {
    let cli = Cli::try_parse_from(["git-veil", "add-file", "--force", "fixture.secret"])
        .expect("add-file --force parses");
    match cli.command {
        Commands::AddFile {
            files,
            force_files,
            remote,
        } => {
            assert!(files.is_empty());
            assert_eq!(force_files, vec!["fixture.secret"]);
            assert_eq!(remote, "origin");
        }
        _ => panic!("expected the AddFile subcommand"),
    }
}

#[test]
fn test_add_file_implies_allow_hide_does_not_refuse() {
    // The full pipeline: init -> trust -> add-key -> add-file -> hide.
    // add-file records the allowance on this machine, so hide first-encrypts
    // without an exit-72 refusal. Without the allowance this hide would
    // refuse: the ciphertext is not in the git index yet.
    let fixture = TestRepo::new("add-file-implies-allow");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    let plaintext = b"SECRET=value\n";
    fixture.add_file(".env", plaintext);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide must not refuse a path the user added on this machine");
    assert!(fixture.repo.join(".env.secret").exists());
}

// ---------------------------------------------------------------------------
// hide + reveal
// ---------------------------------------------------------------------------

#[test]
fn test_hide_reveal_roundtrip() {
    let fixture = TestRepo::new("hide-reveal");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    let plaintext = b"SECRET=value\nAPI_KEY=abc123\n";
    fixture.add_file(".env", plaintext);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    // Both copies exist, matching git-secret, which does not delete the
    // plaintext by default.
    assert!(
        fixture.repo.join(".env").exists(),
        "plaintext should still exist"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext should exist"
    );

    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        fixture.tracked_names(),
    )
    .expect("reveal");

    let revealed = fs::read(fixture.repo.join(".env")).unwrap();
    assert_eq!(revealed, plaintext);
    // Both copies exist, matching git-secret, which does not delete the
    // ciphertext on reveal.
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext should still exist"
    );
}

#[test]
fn test_hide_creates_valid_age_ciphertext() {
    let fixture = TestRepo::new("hide-format");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"test data\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    // age ciphertext starts with the age header bytes
    let ciphertext = fs::read(fixture.repo.join(".env.secret")).unwrap();
    assert!(!ciphertext.is_empty(), "ciphertext should not be empty");
    // age binary format starts with "age-encryption.org/v1"
    assert!(
        ciphertext.starts_with(b"age-encryption.org"),
        "should be age format"
    );
}

#[test]
fn test_hide_no_keys_fails() {
    let repo = TempDir::new("hide-no-keys");
    let key_store = TempDir::new("hide-no-keys-keys");
    init_git_repo(&repo.path);

    let identity = generate_x25519_private_key();
    let recipient = x25519_public_key_encoding(&identity);
    let (signing_key, verifying_hex) = generate_signing_keypair();

    fs::write(
        repo.join("owner.age"),
        format!("{}\n", identity.to_string().expose_secret()),
    )
    .unwrap();
    fs::write(
        key_store.join("signing-keys.txt"),
        format!("{}\n", hex::encode(signing_key.to_bytes())),
    )
    .unwrap();
    fs::write(
        key_store.join("owner.verifying"),
        format!("{}\n{}\n", verifying_hex, recipient),
    )
    .unwrap();

    cmd_init(
        &repo.path,
        &key_store.join("owner.verifying"),
        "origin",
        &key_store.path,
        false,
        false,
    )
    .expect("init");
    cmd_import(&repo.path, &["owner.age".to_string()], &key_store.path).expect("import");

    fs::write(repo.join(".env"), "SECRET=hello\n").unwrap();
    cmd_add_file(
        &repo.path,
        vec![".env".to_string()],
        "origin",
        &key_store.path,
    )
    .expect("add-file");

    let result = cmd_hide(
        &repo.path,
        "origin",
        &key_store.path,
        true,
        vec![".env".to_string()],
    );
    assert!(result.is_err(), "hide with no keys should fail");
}

// ---------------------------------------------------------------------------
// cat
// ---------------------------------------------------------------------------

#[test]
fn test_cat_decrypts_to_stdout() {
    let fixture = TestRepo::new("cat");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    let plaintext = b"cat me\n";
    fixture.add_file(".env", plaintext);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    let result = cmd_cat(
        &fixture.repo.path,
        ".env",
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    )
    .expect("cat");

    assert_eq!(result, plaintext);
    // cat should not touch disk. Both plaintext and ciphertext exist.
    assert!(
        fixture.repo.join(".env").exists(),
        "cat should not delete plaintext"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "cat should not delete ciphertext"
    );
}

#[test]
fn test_cat_untracked_file_fails() {
    let fixture = TestRepo::new("cat-untracked");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"secret\n");
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    fs::write(fixture.repo.join("other.txt"), b"other\n").unwrap();
    let result = cmd_cat(
        &fixture.repo.path,
        "other.txt",
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    );
    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// reveal with one file (the single-file restore)
// ---------------------------------------------------------------------------

#[test]
fn test_reveal_single_file_restores_plaintext() {
    let fixture = TestRepo::new("reveal-single");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"reveal me\n");
    fixture.add_file("config.yml", b"keep hidden\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    // reveal covers exactly the named files: one name restores one file
    // and leaves every other file hidden (the single-file restore).
    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec![".env".to_string()],
    )
    .expect("reveal .env");

    // reveal restores the plaintext and does not delete the ciphertext
    // (matching git-secret).
    assert!(fixture.repo.join(".env").exists());
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext should still exist"
    );
    // other file still has both plaintext and ciphertext
    assert!(fixture.repo.join("config.yml").exists());
    assert!(fixture.repo.join("config.yml.secret").exists());
}

// ---------------------------------------------------------------------------
// changes
// ---------------------------------------------------------------------------

#[test]
fn test_changes_detects_modification() {
    let fixture = TestRepo::new("changes");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"ORIGINAL=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    fs::write(fixture.repo.join(".env"), b"MODIFIED=different\n").unwrap();

    let changed = cmd_changes(
        &fixture.repo.path,
        vec![],
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    )
    .expect("changes");

    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0], PathBuf::from(".env"));
}

#[test]
fn test_changes_no_modification() {
    let fixture = TestRepo::new("changes-none");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SAME=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    fs::write(fixture.repo.join(".env"), b"SAME=value\n").unwrap();

    let changed = cmd_changes(
        &fixture.repo.path,
        vec![],
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    )
    .expect("changes");

    assert!(changed.is_empty(), "no changes expected");
}

/// stdout carries only the diff data (`changed: <file>` header plus
/// `-`/`+` lines); the closing summary and the unchanged chatter are
/// gone. The summary belongs on stderr now. Binary-driven through the
/// full add-file -> hide -> edit -> changes pipeline so the streams are
/// actually separated.
#[test]
fn test_changes_binary_splits_diff_data_and_summary_streams() {
    let fixture = TestRepo::new("changes-binary");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"ORIGINAL=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    fs::write(fixture.repo.join(".env"), b"MODIFIED=different\n").unwrap();

    let output = run_cli(
        &fixture,
        &["changes", ".env", "--email", "alice@example.com"],
    );
    assert!(
        output.status.success(),
        "changes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("changes stdout is utf8");
    let stderr = String::from_utf8(output.stderr).expect("changes stderr is utf8");

    assert!(
        stdout.contains("changed: .env"),
        "stdout carries the changed header: {stdout}"
    );
    assert!(
        stdout.contains("- ORIGINAL=value") && stdout.contains("+ MODIFIED=different"),
        "stdout carries the -/+ diff lines: {stdout}"
    );
    assert!(
        !stdout.contains("unchanged:"),
        "unchanged is silence, not a stdout line: {stdout}"
    );
    assert!(
        !stdout.contains("files with changes"),
        "the summary must not be on stdout: {stdout}"
    );
    assert!(
        stderr.contains("1 files with changes"),
        "the closing summary is a stderr note: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// remove-key
// ---------------------------------------------------------------------------

#[test]
fn test_remove_key_removes_from_keyring() {
    let fixture = TestRepo::new("remove-key");

    fixture.add_collaborator("alice@example.com");
    fixture.add_collaborator("bob@example.com");

    cmd_remove_key(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect("remove-key");

    let keyring_text = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();
    let keyring = Keyring::parse(&keyring_text).expect("parse keyring");
    assert_eq!(keyring.entries.len(), 1);
    assert_eq!(keyring.entries[0].email, "bob@example.com");
    assert!(keyring.signature.is_some(), "keyring should be re-signed");
}

#[test]
fn test_remove_key_not_in_keyring_fails() {
    let fixture = TestRepo::new("remove-key-missing");

    fixture.add_collaborator("alice@example.com");

    let result = cmd_remove_key(
        &fixture.repo.path,
        "nobody@example.com",
        "origin",
        &fixture.key_store.path,
        None,
    );
    assert!(result.is_err());
}

#[test]
fn test_remove_key_re_signs_keyring() {
    let fixture = TestRepo::new("remove-key-resign");

    fixture.add_collaborator("alice@example.com");

    let before = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();

    cmd_remove_key(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect("remove-key");

    let after = fs::read_to_string(fixture.repo.join(".git-veil/keyring")).unwrap();
    assert_ne!(before, after);

    cmd_verify_keys(&fixture.repo.path, "origin", &fixture.key_store.path)
        .expect("verify after remove-key");
}

// ---------------------------------------------------------------------------
// --signing-key parse shape: full verifying key only
// ---------------------------------------------------------------------------

#[test]
fn test_add_key_signing_key_index_form_is_a_parse_error() {
    let err = Cli::try_parse_from([
        "git-veil",
        "add-key",
        "alice@example.com",
        "alice.pub",
        "--signing-key",
        "1",
    ])
    .unwrap_err();
    assert!(err.use_stderr(), "the index form must be rejected");
}

#[test]
fn test_add_key_signing_key_fingerprint_form_is_a_parse_error() {
    // The 16-hex fingerprint form is not accepted. It must not even parse.
    let err = Cli::try_parse_from([
        "git-veil",
        "add-key",
        "alice@example.com",
        "alice.pub",
        "--signing-key",
        "ABCDEF0123456789",
    ])
    .unwrap_err();
    assert!(err.use_stderr(), "the fingerprint form must be rejected");
}

#[test]
fn test_add_key_signing_key_verifying_key_form_parses_normalized() {
    let cli = Cli::try_parse_from([
        "git-veil",
        "add-key",
        "alice@example.com",
        "alice.pub",
        "--signing-key",
        &"A".repeat(64),
    ])
    .expect("the full verifying key form parses");
    match cli.command {
        Commands::AddKey { signing_key, .. } => {
            assert_eq!(signing_key.as_deref(), Some("a".repeat(64).as_str()));
        }
        _ => panic!("expected the AddKey subcommand"),
    }
}

#[test]
fn test_remove_key_signing_key_index_form_is_a_parse_error() {
    let err = Cli::try_parse_from([
        "git-veil",
        "remove-key",
        "alice@example.com",
        "--signing-key",
        "2",
    ])
    .unwrap_err();
    assert!(err.use_stderr(), "the index form must be rejected");
}

#[test]
fn test_remove_key_signing_key_fingerprint_form_is_a_parse_error() {
    let err = Cli::try_parse_from([
        "git-veil",
        "remove-key",
        "alice@example.com",
        "--signing-key",
        "0123456789abcdef",
    ])
    .unwrap_err();
    assert!(err.use_stderr(), "the fingerprint form must be rejected");
}

#[test]
fn test_remove_key_signing_key_verifying_key_form_parses() {
    let cli = Cli::try_parse_from([
        "git-veil",
        "remove-key",
        "alice@example.com",
        "--signing-key",
        &"b".repeat(64),
    ])
    .expect("the full verifying key form parses");
    match cli.command {
        Commands::RemoveKey { signing_key, .. } => {
            assert_eq!(signing_key.as_deref(), Some("b".repeat(64).as_str()));
        }
        _ => panic!("expected the RemoveKey subcommand"),
    }
}

// ---------------------------------------------------------------------------
// list-keys
// ---------------------------------------------------------------------------

#[test]
fn test_list_keys_succeeds() {
    let fixture = TestRepo::new("list-keys");

    fixture.add_collaborator("alice@example.com");
    fixture.add_collaborator("bob@example.com");

    cmd_list_keys(&fixture.repo.path, "origin", &fixture.key_store.path).expect("list-keys");
}

/// Success stdout is exactly one `principal fingerprint` pair per line:
/// no banner, no header, no footer. The fingerprint is computed the same
/// way list-keys computes it. Binary-driven so the streams are actually
/// separated.
#[test]
fn test_list_keys_binary_prints_bare_pairs() {
    let fixture = TestRepo::new("list-keys-binary");

    let (_, recipient) = fixture.add_collaborator("alice@example.com");
    let fingerprint = git_veil::fingerprint_for_public_key("alice@example.com", &recipient);

    let output = run_cli(&fixture, &["list-keys"]);
    assert!(
        output.status.success(),
        "list-keys failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("list-keys stdout is utf8");
    assert_eq!(
        stdout.trim(),
        format!("alice@example.com {}", fingerprint),
        "one bare pair, exactly"
    );
    assert!(
        !stdout.contains("keyring signature verified"),
        "no banner in the bare listing: {stdout}"
    );
    assert!(
        !stdout.contains("Keys in keyring:"),
        "no header in the bare listing: {stdout}"
    );
    assert!(
        !stdout.contains("Total:"),
        "no footer in the bare listing: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// repo-id
// ---------------------------------------------------------------------------

#[test]
fn test_repo_id() {
    let fixture = TestRepo::new("repo-id");

    cmd_repo_id(&fixture.repo.path, "origin").expect("repo-id");
}

/// stdout is exactly the derived repo id on one bare line: no
/// "Repository ID:"/"Remote:"/"Push URL:" labels. The fixture's remote is
/// git@github.com:owner/fara.git, which derives fara+owner@github.com.
/// Binary-driven so the streams are actually separated.
#[test]
fn test_repo_id_binary_prints_one_bare_line() {
    let fixture = TestRepo::new("repo-id-binary");

    let output = run_cli(&fixture, &["repo-id"]);
    assert!(
        output.status.success(),
        "repo-id failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("repo-id stdout is utf8");
    assert_eq!(stdout.trim(), "fara+owner@github.com", "one bare value");
    assert!(
        !stdout.contains("Repository ID:"),
        "no label in the bare output: {stdout}"
    );
    assert!(
        !stdout.contains("Remote:"),
        "no remote line in the bare output: {stdout}"
    );
    assert!(
        !stdout.contains("Push URL:"),
        "no push URL line in the bare output: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// whoami
// ---------------------------------------------------------------------------

#[test]
fn test_whoami() {
    let fixture = TestRepo::new("whoami");

    cmd_whoami(&fixture.repo.path, None, &fixture.key_store.path).expect("whoami");
}

/// The principal label is committed in the public keyring. It is a public
/// repository fact, so whoami prints it. This test drives the built
/// binary because the label is asserted on stdout.
#[test]
fn test_whoami_prints_the_principal_label() {
    let key_store = TempDir::new("whoami-principal-ks");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
        .arg("whoami")
        .arg("--email")
        .arg("alice@example.com")
        .arg("--git-veil-home")
        .arg(&key_store.path)
        .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
        .output()
        .expect("run git-veil whoami");
    assert!(
        output.status.success(),
        "whoami failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf8");
    assert_eq!(
        stdout.trim(),
        "alice@example.com",
        "whoami prints the bare principal, exactly: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

#[test]
fn test_export_by_recipient() {
    let fixture = TestRepo::new("export");

    let (_, recipient) = fixture.add_collaborator("alice@example.com");

    // Import the collaborator's public key into the key store so export can
    // find it
    git_veil::import_x25519_public_key_to_store(&fixture.key_store.path, &recipient).unwrap();

    let exported = export_public_key(&fixture.key_store.path, &recipient).unwrap();
    assert_eq!(exported.trim(), recipient);
}

#[test]
fn test_export_by_fingerprint_is_not_an_identifier() {
    // Export selects by public key string only. A 64-hex binding
    // fingerprint is not an export identifier.
    let fixture = TestRepo::new("export-fp");

    let (_, recipient) = fixture.add_collaborator("alice@example.com");
    let fingerprint = git_veil::fingerprint_for_public_key("alice@example.com", &recipient);

    git_veil::import_x25519_public_key_to_store(&fixture.key_store.path, &recipient).unwrap();

    let result = export_public_key(&fixture.key_store.path, &fingerprint);
    assert!(
        result.is_err(),
        "a fingerprint must not select a key for export"
    );
}

#[test]
fn test_export_not_found_fails() {
    let fixture = TestRepo::new("export-missing");

    let result = export_public_key(&fixture.key_store.path, "age1nonexistent");
    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// forget
// ---------------------------------------------------------------------------

#[test]
fn test_forget_preserves_private_key_mode() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = TestRepo::new("forget-private-key-mode");
    let (collab_identity, recipient) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");
    let identities_path = fixture.key_store.path.join("identities.txt");

    #[cfg(unix)]
    {
        let before = fs::metadata(&identities_path)
            .expect("read identities mode before forget")
            .permissions()
            .mode();
        assert_eq!(
            before & 0o777,
            0o600,
            "imported private-key store starts 0600"
        );
    }

    cmd_forget(&fixture.key_store.path, &recipient, false).expect("forget");

    let identities =
        git_veil::load_x25519_private_keys_from_store(&fixture.key_store.path).unwrap();
    let retained = identities
        .iter()
        .any(|(_, r)| *r == fixture.owner_recipient);
    assert!(retained, "owner private key remains after forget");

    #[cfg(unix)]
    {
        let after = fs::metadata(&identities_path)
            .expect("read identities mode after forget")
            .permissions()
            .mode();
        assert_eq!(
            after & 0o777,
            0o600,
            "forget preserves 0600 private-key mode"
        );
    }
}

#[test]
fn test_forget_by_public_key() {
    let fixture = TestRepo::new("forget");

    let (collab_identity, recipient) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    cmd_forget(&fixture.key_store.path, &recipient, false).expect("forget");

    // The collaborator's private key should be gone. The owner's private
    // key remains.
    let identities =
        git_veil::load_x25519_private_keys_from_store(&fixture.key_store.path).unwrap();
    let collab_recipient = x25519_public_key_encoding(&collab_identity);
    let found = identities.iter().any(|(_, r)| *r == collab_recipient);
    assert!(!found, "collaborator identity should be removed");
}

#[test]
fn test_forget_by_fingerprint_is_not_an_identifier() {
    // Forget selects by public key string only. A 64-hex binding
    // fingerprint removes nothing.
    let fixture = TestRepo::new("forget-fp");

    let (collab_identity, recipient) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");
    let fingerprint = git_veil::fingerprint_for_public_key("alice@example.com", &recipient);

    let result = cmd_forget(&fixture.key_store.path, &fingerprint, false);
    assert!(
        result.is_err(),
        "a fingerprint must not select a key for forget"
    );

    // Nothing was removed.
    let identities =
        git_veil::load_x25519_private_keys_from_store(&fixture.key_store.path).unwrap();
    let collab_recipient = x25519_public_key_encoding(&collab_identity);
    assert!(identities.iter().any(|(_, r)| *r == collab_recipient));
}

#[test]
fn test_forget_refuses_corrupt_identity_line_and_names_it() {
    let fixture = TestRepo::new("forget-corrupt");

    let (_collab_identity, recipient) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&_collab_identity, "alice.age");

    // Corrupt the store: a truncated identities.txt line the tool cannot
    // parse
    let identities_path = fixture.key_store.path.join("identities.txt");
    let corrupt =
        fs::read_to_string(&identities_path).unwrap() + "AGE-SECRET-KEY-1TRUNCATEDGARBAGE\n";
    fs::write(&identities_path, &corrupt).unwrap();

    // Removing any key must refuse, exit 62, and name the corrupt line
    let err = cmd_forget(&fixture.key_store.path, &recipient, false)
        .expect_err("forget must refuse a corrupt store");
    let message = format!("{:#}", err);
    assert_eq!(
        git_veil::exit_code_of(&err),
        git_veil::ExitCode::KeyParseFailure as i32,
        "corrupt store line exits 62: {message}"
    );
    assert!(
        message.contains("corrupt key store line"),
        "error states the corrupt line: {message}"
    );

    // The store is untouched: forget never rewrites what it cannot parse
    let after = fs::read_to_string(&identities_path).unwrap();
    assert_eq!(after, corrupt, "store unchanged by the refused run");
}

#[test]
fn test_forget_refuses_corrupt_recipient_line_and_names_it() {
    let fixture = TestRepo::new("forget-corrupt-recipients");

    let (_identity, recipient) = fixture.add_collaborator("alice@example.com");
    git_veil::import_x25519_public_key_to_store(&fixture.key_store.path, &recipient).unwrap();

    // Corrupt recipients.txt with a line that is not a parseable
    // age1... public key encoding
    let recipients_path = fixture.key_store.path.join("recipients.txt");
    let corrupt = fs::read_to_string(&recipients_path).unwrap() + "not-a-recipient\n";
    fs::write(&recipients_path, &corrupt).unwrap();

    let err = cmd_forget(&fixture.key_store.path, &recipient, false)
        .expect_err("forget must refuse a corrupt recipients store");
    let message = format!("{:#}", err);
    assert_eq!(
        git_veil::exit_code_of(&err),
        git_veil::ExitCode::KeyParseFailure as i32,
        "corrupt recipients.txt line exits 62: {message}"
    );
    assert!(
        message.contains("corrupt key store line"),
        "error states the corrupt line: {message}"
    );

    // The store is untouched: forget never rewrites what it cannot parse
    let after = fs::read_to_string(&recipients_path).unwrap();
    assert_eq!(after, corrupt, "store unchanged by the refused run");
}

#[test]
fn test_forget_only_private_key_refuses_without_yes() {
    let fixture = TestRepo::new("forget-only");

    let result = cmd_forget(&fixture.key_store.path, &fixture.owner_recipient, false);
    assert!(result.is_err(), "should refuse to remove only private key");
    assert!(result.unwrap_err().to_string().contains("only private key"));
}

#[test]
fn test_forget_only_private_key_with_yes() {
    let fixture = TestRepo::new("forget-only-yes");

    cmd_forget(&fixture.key_store.path, &fixture.owner_recipient, true).expect("forget with --yes");

    let identities =
        git_veil::load_x25519_private_keys_from_store(&fixture.key_store.path).unwrap();
    assert!(identities.is_empty());
}

// ---------------------------------------------------------------------------
// clean
// ---------------------------------------------------------------------------

#[test]
fn test_clean_refuses_without_yes() {
    let fixture = TestRepo::new("clean-refuse");

    fixture.add_collaborator("alice@example.com");
    fixture.add_file(".env", b"secret\n");

    let result = cmd_clean(&fixture.repo.path, false);
    assert!(result.is_err(), "clean should refuse without --yes");
}

#[test]
fn test_clean_with_yes() {
    let fixture = TestRepo::new("clean-yes");

    fixture.add_collaborator("alice@example.com");
    fixture.add_file(".env", b"secret\n");

    cmd_clean(&fixture.repo.path, true).expect("clean");

    assert!(!fixture.repo.join(".git-veil").exists());
}

#[test]
fn test_clean_empty_repo_no_yes_ok() {
    let fixture = TestRepo::new("clean-empty");

    cmd_clean(&fixture.repo.path, false).expect("clean empty repo");
    assert!(!fixture.repo.join(".git-veil").exists());
}

// ---------------------------------------------------------------------------
// Encryption to multiple keys
// ---------------------------------------------------------------------------

#[test]
fn test_multi_recipient_hide_reveal() {
    let fixture = TestRepo::new("multi-recipient");

    let (alice_identity, _) = fixture.add_collaborator("alice@example.com");
    let (bob_identity, _) = fixture.add_collaborator("bob@example.com");

    fixture.import_identity(&alice_identity, "alice.age");
    fixture.import_identity(&bob_identity, "bob.age");

    let plaintext = b"shared secret\n";
    fixture.add_file(".env", plaintext);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        fixture.tracked_names(),
    )
    .expect("alice reveal");

    let revealed = fs::read(fixture.repo.join(".env")).unwrap();
    assert_eq!(revealed, plaintext);

    // Re-hide for bob while retaining plaintext with the opt-out flag.
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("re-hide");

    cmd_reveal(
        &fixture.repo.path,
        "bob@example.com",
        "origin",
        &fixture.key_store.path,
        fixture.tracked_names(),
    )
    .expect("bob reveal");

    let revealed = fs::read(fixture.repo.join(".env")).unwrap();
    assert_eq!(revealed, plaintext);
}

// ---------------------------------------------------------------------------
// Keyring tamper detection
// ---------------------------------------------------------------------------

#[test]
fn test_tampered_keyring_fails_verify() {
    let fixture = TestRepo::new("tamper");

    fixture.add_collaborator("alice@example.com");

    let keyring_path = fixture.repo.join(".git-veil/keyring");
    let original = fs::read_to_string(&keyring_path).unwrap();
    let tampered = original.replace("alice@example.com", "mallory@example.com");
    fs::write(&keyring_path, &tampered).unwrap();

    let result = cmd_verify_keys(&fixture.repo.path, "origin", &fixture.key_store.path);
    assert!(result.is_err(), "tampered keyring should fail verification");
}

// ---------------------------------------------------------------------------
// Full lifecycle
// ---------------------------------------------------------------------------

#[test]
fn test_full_lifecycle() {
    let fixture = TestRepo::new("lifecycle");

    let (alice_identity, _) = fixture.add_collaborator("alice@example.com");
    let (bob_identity, _) = fixture.add_collaborator("bob@example.com");

    fixture.import_identity(&alice_identity, "alice.age");
    fixture.import_identity(&bob_identity, "bob.age");

    fixture.add_file(".env", b"ENV=production\n");
    fixture.add_file("config/secrets.yml", b"api_key: abc123\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    // Both copies exist, matching git-secret, which does not delete the
    // plaintext by default.
    assert!(fixture.repo.join(".env").exists());
    assert!(fixture.repo.join(".env.secret").exists());
    assert!(fixture.repo.join("config/secrets.yml").exists());
    assert!(fixture.repo.join("config/secrets.yml.secret").exists());

    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        fixture.tracked_names(),
    )
    .expect("reveal");

    assert_eq!(
        fs::read(fixture.repo.join(".env")).unwrap(),
        b"ENV=production\n"
    );
    assert_eq!(
        fs::read(fixture.repo.join("config/secrets.yml")).unwrap(),
        b"api_key: abc123\n"
    );

    cmd_remove_key(
        &fixture.repo.path,
        "bob@example.com",
        "origin",
        &fixture.key_store.path,
        None,
    )
    .expect("remove-key");

    cmd_verify_keys(&fixture.repo.path, "origin", &fixture.key_store.path)
        .expect("verify after remove-key");

    cmd_clean(&fixture.repo.path, true).expect("clean");
    assert!(!fixture.repo.join(".git-veil").exists());
}

// ---------------------------------------------------------------------------
// Plaintext lifecycle tests
//
// Hide shreds and removes the plaintext by default. --keep-plaintext leaves
// both copies in place, matching git-secret.
// ---------------------------------------------------------------------------

#[test]
fn test_hide_keep_plaintext_leaves_both_copies() {
    let fixture = TestRepo::new("hide-keeps-plaintext");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SECRET=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    assert!(
        fixture.repo.join(".env").exists(),
        "plaintext must remain untouched by hide --keep-plaintext"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext must exist"
    );
}

#[test]
fn test_hide_shreds_plaintext_by_default() {
    let fixture = TestRepo::new("hide-shreds-plaintext");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SECRET=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        fixture.tracked_names(),
    )
    .expect("hide (default shreds plaintext)");

    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext must exist"
    );
    assert!(
        !fixture.repo.join(".env").exists(),
        "plaintext must be removed by hide by default"
    );
}

#[test]
fn test_hide_of_an_already_hidden_name_refuses_at_resolution() {
    let fixture = TestRepo::new("hide-already-hidden");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SECRET=value\n");
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec![".env".to_string()],
    )
    .expect("hide");
    assert!(!fixture.repo.join(".env").exists());

    // The plaintext is removed, so the name no longer exists on disk.
    // Naming it refuses: hide resolves paths the way add-file does. Reveal
    // restores the plaintext, then hide re-encrypts.
    let err = cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec![".env".to_string()],
    )
    .expect_err("an absent plaintext does not resolve");
    assert!(
        format!("{:#}", err).contains(".env"),
        "the refusal names the unresolvable path"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext untouched by the refusal"
    );
}

#[test]
fn test_reveal_does_not_delete_ciphertext() {
    let fixture = TestRepo::new("reveal-keeps-ciphertext");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SECRET=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        fixture.tracked_names(),
    )
    .expect("reveal");

    assert!(
        fixture.repo.join(".env").exists(),
        "plaintext must exist after reveal"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext must NOT be deleted by reveal"
    );
}

#[test]
fn test_reveal_single_file_does_not_delete_ciphertext() {
    let fixture = TestRepo::new("reveal-single-keeps-ciphertext");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SECRET=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec![".env".to_string()],
    )
    .expect("reveal");

    assert!(
        fixture.repo.join(".env").exists(),
        "plaintext must exist after reveal"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext must NOT be deleted by reveal"
    );
}

#[test]
fn test_add_file_auto_gitignores_file() {
    let fixture = TestRepo::new("add-file-gitignore");

    fs::write(fixture.repo.join("newsecret.txt"), b"secret\n").unwrap();

    // .gitignore does not contain newsecret.txt yet
    let gitignore = fs::read_to_string(fixture.repo.join(".gitignore")).unwrap_or_default();
    assert!(!gitignore.contains("newsecret.txt"));

    cmd_add_file(
        &fixture.repo.path,
        vec!["newsecret.txt".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file");

    // git-secret auto-adds the file to .gitignore. git-veil must match.
    let gitignore = fs::read_to_string(fixture.repo.join(".gitignore")).unwrap_or_default();
    assert!(
        gitignore.contains("newsecret.txt"),
        "add-file must auto-add file to .gitignore"
    );

    // git check-ignore must confirm
    let output = std::process::Command::new("git")
        .current_dir(&fixture.repo.path)
        .args(["check-ignore", "newsecret.txt"])
        .output()
        .expect("git check-ignore");
    assert!(
        output.status.success(),
        "git check-ignore must confirm the file is ignored"
    );
}

#[test]
fn test_cat_does_not_touch_disk() {
    let fixture = TestRepo::new("cat-no-disk");

    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");

    fixture.add_file(".env", b"SECRET=value\n");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        fixture.tracked_names(),
    )
    .expect("hide");

    let _ = cmd_cat(
        &fixture.repo.path,
        ".env",
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    )
    .expect("cat");

    assert!(
        fixture.repo.join(".env").exists(),
        "plaintext must not be touched by cat"
    );
    assert!(
        fixture.repo.join(".env.secret").exists(),
        "ciphertext must not be touched by cat"
    );
}

// ---------------------------------------------------------------------------
// rotate
// ---------------------------------------------------------------------------

/// `hide --all` is a usage error: hide covers exactly the named files,
/// and the ring-change pass is its own command.
#[test]
fn test_hide_all_is_a_clap_usage_error() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
        .args(["hide", "--all"])
        .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
        .output()
        .expect("run git-veil hide --all");
    assert_eq!(
        output.status.code(),
        Some(2),
        "clap usage errors exit 2: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unexpected argument"),
        "clap reports the unknown argument: {stderr}"
    );
}

/// Ring-change guidance is opt-in. The default remains Unix-clean: the
/// factual report is on stdout and a successful command has no stderr tips.
#[test]
fn test_add_key_and_remove_key_tips_name_rotate() {
    let fixture = TestRepo::new("rotate-note");

    let collab_identity = generate_x25519_private_key();
    let recipient = x25519_public_key_encoding(&collab_identity);

    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
            .args(args)
            .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
            .env("GIT_VEIL_HOME", &fixture.key_store.path)
            .current_dir(&fixture.repo.path)
            .output()
            .expect("run git-veil")
    };

    let out = run(&["add-key", "bob@example.com", &recipient]);
    assert!(
        out.status.success(),
        "add-key failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).expect("add-key stderr is utf8");
    assert!(stderr.is_empty(), "tips are silent by default: {stderr}");

    let out = run(&["--tips", "remove-key", "bob@example.com"]);
    assert!(
        out.status.success(),
        "remove-key with tips failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).expect("remove-key stderr is utf8");
    assert!(
        stderr.contains(
            "note: the keyring has changed. To re-encrypt to the updated keyring, run the rotate command."
        ),
        "--tips prints the rotate note on stderr: {stderr}"
    );

    let out = run(&["add-key", "bob@example.com", &recipient]);
    assert!(
        out.status.success(),
        "add-key after removal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).expect("remove-key stderr is utf8");
    assert!(stderr.is_empty(), "tips are silent by default: {stderr}");

    let out = run(&["--tips", "remove-key", "bob@example.com"]);
    assert!(out.status.success(), "remove-key with tips failed");
    let stderr = String::from_utf8(out.stderr).expect("remove-key stderr is utf8");
    assert!(
        stderr.contains(
            "note: the keyring has changed. To re-encrypt to the updated keyring, run the rotate command."
        ),
        "--tips prints the rotate note on stderr: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// aliases and the tell hard cut
//
// add-file and remove-file keep the muscle-memory aliases add and rm.
// The retired names are gone with no deprecation shim: an unknown
// subcommand is a clap usage error (exit 2).
// ---------------------------------------------------------------------------

/// `git-veil add` is a retained alias of `git-veil add-file`.
#[test]
fn test_add_alias_tracks_files() {
    let fixture = TestRepo::new("alias-add");

    fs::write(fixture.repo.join(".env"), "SECRET=hello\n").unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
        .args(["add", ".env"])
        .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
        .env("GIT_VEIL_HOME", &fixture.key_store.path)
        .current_dir(&fixture.repo.path)
        .output()
        .expect("run git-veil add");
    assert!(
        output.status.success(),
        "the add alias must track the file: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let tracked = TrackedFiles::load(&fixture.repo.join(".git-veil/tracked.json")).unwrap();
    assert!(tracked.contains(&PathBuf::from(".env")));
}

/// `git-veil rm` is a retained alias of `git-veil remove-file`.
#[test]
fn test_rm_alias_untracks_files() {
    let fixture = TestRepo::new("alias-rm");

    fs::write(fixture.repo.join(".env"), "SECRET=hello\n").unwrap();
    cmd_add_file(
        &fixture.repo.path,
        vec![".env".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
        .args(["rm", ".env"])
        .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
        .env("GIT_VEIL_HOME", &fixture.key_store.path)
        .current_dir(&fixture.repo.path)
        .output()
        .expect("run git-veil rm");
    assert!(
        output.status.success(),
        "the rm alias must untrack the file: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let tracked = TrackedFiles::load(&fixture.repo.join(".git-veil/tracked.json")).unwrap();
    assert!(tracked.is_empty());
}

/// `tell` is a hard cut: the retired name is an unknown subcommand, a
/// clap usage error that exits 2 (the same shape as the hide --all
/// usage error).
#[test]
fn test_tell_is_an_unknown_subcommand() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_git-veil"))
        .args(["tell", "bob@example.com", "age1xxxx"])
        .env("GIT_VEIL_SKIP_PERMISSIONS", "1")
        .output()
        .expect("run git-veil tell");
    assert_eq!(
        output.status.code(),
        Some(2),
        "clap usage errors exit 2: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unrecognized subcommand"),
        "clap reports the unknown subcommand: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// Directory tracking through add-file and allow
// ---------------------------------------------------------------------------

/// Creates a directory tree under the fixture repo with the given inner
/// files, and returns the repo-relative path of the tree root.
fn create_dir_tree(fixture: &TestRepo, root: &str, inner_files: &[&str]) -> PathBuf {
    let tree = fixture.repo.join(root);
    fs::create_dir_all(&tree).expect("create tree root");
    for inner in inner_files {
        let path = tree.join(inner);
        fs::create_dir_all(path.parent().unwrap()).expect("create inner parent");
        fs::write(&path, format!("{inner}\n")).expect("write inner file");
    }
    PathBuf::from(root)
}

#[test]
fn test_add_file_directory_records_one_entry_and_gitignores_root() {
    let fixture = TestRepo::new("add-file-directory");
    let root = create_dir_tree(
        &fixture,
        "docs/confidential",
        &["notes.md", "sub/config.yml", "sub/deep/leaf.txt"],
    );

    cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file directory");

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert_eq!(tracked.len(), 1, "a directory is one manifest entry");
    assert_eq!(
        tracked.kind_of(&root),
        Some(TrackedKind::Directory),
        "the entry must be typed as a directory"
    );
    // Inner filenames are not separate manifest entries.
    for inner in [
        "docs/confidential/notes.md",
        "docs/confidential/sub/config.yml",
        "docs/confidential/sub/deep/leaf.txt",
    ] {
        assert!(
            !tracked.contains(&PathBuf::from(inner)),
            "{inner} must not be a separate manifest entry"
        );
    }

    // The root itself is gitignored by a literal rule, confirmed by git.
    let gitignore = fs::read_to_string(fixture.repo.join(".gitignore")).unwrap();
    assert!(
        gitignore.contains("docs/confidential"),
        "the directory root must be gitignored: {gitignore}"
    );
    let output = std::process::Command::new("git")
        .current_dir(&fixture.repo.path)
        .args(["check-ignore", "--", "docs/confidential"])
        .output()
        .expect("git check-ignore");
    assert!(
        output.status.success(),
        "git must confirm the directory root is ignored"
    );

    // add-file-implies-allow consent covers the directory path.
    let repo_id =
        derive_repo_id(&get_remote_push_url(&fixture.repo.path, "origin").unwrap()).unwrap();
    let pin = TrustPinStore::read_pin(&fixture.key_store.path, &repo_id)
        .unwrap()
        .unwrap();
    assert!(
        AllowanceStore::contains(
            &fixture.key_store.path,
            &repo_id,
            &pin,
            "owner@example.com",
            &root
        ),
        "add-file must record the directory allowance"
    );
}

#[cfg(unix)]
#[test]
fn test_add_file_directory_refuses_root_symlink() {
    let fixture = TestRepo::new("add-file-dir-root-link");
    fs::create_dir_all(fixture.repo.join("real")).unwrap();
    fs::write(fixture.repo.join("real/secret.txt"), b"secret\n").unwrap();
    std::os::unix::fs::symlink(fixture.repo.join("real"), fixture.repo.join("docs")).unwrap();

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a symlink directory root must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(
        tracked.is_empty(),
        "nothing may be tracked after the refusal"
    );
}

#[cfg(unix)]
#[test]
fn test_add_file_directory_refuses_ancestor_symlink() {
    let fixture = TestRepo::new("add-file-dir-ancestor-link");
    fs::create_dir_all(fixture.repo.join("real/inner")).unwrap();
    fs::write(fixture.repo.join("real/inner/secret.txt"), b"secret\n").unwrap();
    std::os::unix::fs::symlink(fixture.repo.join("real"), fixture.repo.join("docs")).unwrap();

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs/inner".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a symlink ancestor must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(
        tracked.is_empty(),
        "nothing may be tracked after the refusal"
    );
}

#[cfg(unix)]
#[test]
fn test_add_file_directory_refuses_inner_symlink() {
    let fixture = TestRepo::new("add-file-dir-inner-link");
    create_dir_tree(&fixture, "docs/confidential", &["notes.md"]);
    std::os::unix::fs::symlink(
        fixture.repo.join("docs/confidential/notes.md"),
        fixture.repo.join("docs/confidential/escape"),
    )
    .unwrap();

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("an inner symlink must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(
        tracked.is_empty(),
        "nothing may be tracked after the refusal"
    );
}

#[cfg(unix)]
#[test]
fn test_add_file_directory_refuses_fifo() {
    let fixture = TestRepo::new("add-file-dir-fifo");
    create_dir_tree(&fixture, "docs/confidential", &[]);
    let fifo = fixture.repo.join("docs/confidential/pipe");
    let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    unsafe {
        assert_eq!(libc::mkfifo(c_path.as_ptr(), 0o600), 0, "mkfifo");
    }

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a non-regular file must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
}

#[cfg(unix)]
#[test]
fn test_add_file_directory_refuses_hard_links() {
    let fixture = TestRepo::new("add-file-dir-hardlink");
    create_dir_tree(&fixture, "docs/confidential", &["a.txt"]);
    std::fs::hard_link(
        fixture.repo.join("docs/confidential/a.txt"),
        fixture.repo.join("docs/confidential/b.txt"),
    )
    .unwrap();

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a hard-linked file must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
}

#[test]
fn test_add_file_directory_overlap_with_tracked_file_is_refused() {
    let fixture = TestRepo::new("add-file-dir-overlap-file");
    create_dir_tree(&fixture, "docs/confidential", &["notes.md"]);
    cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential/notes.md".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("track an inner file");

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a directory overlapping a tracked file must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
    assert!(format!("{err:#}").contains("overlaps"));

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert_eq!(
        tracked.len(),
        1,
        "the refused directory add must not add an entry"
    );
    assert_eq!(
        tracked.kind_of(&PathBuf::from("docs/confidential/notes.md")),
        Some(TrackedKind::File)
    );
}

#[test]
fn test_add_file_directory_overlap_with_tracked_directory_is_refused() {
    let fixture = TestRepo::new("add-file-dir-overlap-dir");
    create_dir_tree(&fixture, "docs/confidential", &["notes.md"]);
    cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("track the directory");

    let err = cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential/notes.md".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a descendant of a tracked directory must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
    assert!(format!("{err:#}").contains("overlaps"));

    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert_eq!(
        tracked.len(),
        1,
        "the refused descendant add must not add an entry"
    );
}

#[test]
fn test_allow_directory_records_directory_allowance() {
    let fixture = TestRepo::new("allow-directory");
    let root = create_dir_tree(&fixture, "docs/confidential", &["notes.md"]);

    cmd_allow(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("allow directory");

    let repo_id =
        derive_repo_id(&get_remote_push_url(&fixture.repo.path, "origin").unwrap()).unwrap();
    let pin = TrustPinStore::read_pin(&fixture.key_store.path, &repo_id)
        .unwrap()
        .unwrap();
    assert!(
        AllowanceStore::contains(
            &fixture.key_store.path,
            &repo_id,
            &pin,
            "owner@example.com",
            &root
        ),
        "allow must record the directory allowance for the directory path"
    );

    // allow touches the manifest: only the key-store consent record.
    let tracked = TrackedFiles::load(&fixture.repo.path.join(".git-veil/tracked.json")).unwrap();
    assert!(tracked.is_empty());
}

#[cfg(unix)]
#[test]
fn test_allow_directory_refuses_symlink_root() {
    let fixture = TestRepo::new("allow-directory-link");
    fs::create_dir_all(fixture.repo.join("real")).unwrap();
    fs::write(fixture.repo.join("real/secret.txt"), b"secret\n").unwrap();
    std::os::unix::fs::symlink(fixture.repo.join("real"), fixture.repo.join("docs")).unwrap();

    let err = cmd_allow(
        &fixture.repo.path,
        vec!["docs".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("a symlink directory root must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
}

// ---------------------------------------------------------------------------
// Directory hide: packed-tree ciphertext and shredding
// ---------------------------------------------------------------------------

/// The directory-secret fixture: a collaborator on the ring, a tracked
/// directory tree, and the repo-relative tracked root.
fn dir_hide_fixture(
    label: &str,
    inner_files: &[&str],
) -> (TestRepo, PathBuf, age::x25519::Identity) {
    let fixture = TestRepo::new(label);
    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");
    let root = create_dir_tree(&fixture, "docs/confidential", inner_files);
    cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file directory");
    (fixture, root, collab_identity)
}

/// The sorted packed file paths of a decrypted directory archive.
fn archive_file_paths(archive: &git_veil::Archive) -> Vec<String> {
    let mut paths: Vec<String> = archive
        .file_paths()
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    paths.sort();
    paths
}

#[test]
fn test_hide_directory_creates_valid_ciphertext_and_removes_tree_by_default() {
    let (fixture, _root, collab_identity) = dir_hide_fixture(
        "hide-directory",
        &["notes.md", "sub/config.yml", "sub/deep/leaf.txt"],
    );

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");

    let secret = fixture.repo.join("docs/confidential.secret");
    assert!(secret.exists(), "the sibling ciphertext must exist");
    let ciphertext = fs::read(&secret).unwrap();
    assert!(
        ciphertext.starts_with(b"age-encryption.org"),
        "the archive must be encrypted as age ciphertext"
    );

    let decrypted = decrypt_with_x25519_private_key(&ciphertext, &collab_identity).unwrap();
    let archive = parse_directory_archive(&decrypted).expect("decrypted archive must validate");
    assert_eq!(
        archive_file_paths(&archive),
        vec![
            "notes.md".to_string(),
            "sub/config.yml".to_string(),
            "sub/deep/leaf.txt".to_string(),
        ],
        "the archive must carry exactly the packed tree files"
    );

    // The whole tree is gone by default, empty directories included; the
    // parent above the tracked root stays.
    assert!(!fixture.repo.join("docs/confidential").exists());
    assert!(!fixture.repo.join("docs/confidential/notes.md").exists());
    assert!(!fixture.repo.join("docs/confidential/sub").exists());
    assert!(fixture.repo.join("docs").is_dir());
}

#[test]
fn test_hide_directory_keep_plaintext_retains_tree() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("hide-directory-keep", &["notes.md", "sub/config.yml"]);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory --keep-plaintext");

    assert!(fixture.repo.join("docs/confidential/notes.md").exists());
    assert!(fixture
        .repo
        .join("docs/confidential/sub/config.yml")
        .exists());
    assert!(fixture.repo.join("docs/confidential.secret").exists());
}

#[cfg(unix)]
#[test]
fn test_hide_directory_refuses_link_introduced_after_add_before_writes() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("hide-directory-link-after-add", &["notes.md"]);
    std::os::unix::fs::symlink(
        fixture.repo.join("notes.md"),
        fixture.repo.join("docs/confidential/escape"),
    )
    .unwrap();

    let err = cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("a symlink inside the tree must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);

    assert!(
        !fixture.repo.join("docs/confidential.secret").exists(),
        "no ciphertext may be written before packing succeeds"
    );
    assert!(
        fixture.repo.join("docs/confidential/notes.md").exists(),
        "the tree must be untouched by the refusal"
    );
}

#[test]
fn test_hide_directory_ciphertext_ignored_exits_40() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("hide-directory-ignored-secret", &["notes.md"]);
    // A broad `*.secret` rule swallows the directory ciphertext: hide must
    // refuse rather than write a ciphertext that can never be committed.
    fs::write(
        fixture.repo.join(".gitignore"),
        b"docs/confidential\n*.secret\n",
    )
    .unwrap();

    let err = cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("an ignored ciphertext path must refuse");
    assert_eq!(
        exit_code_of(&err),
        ExitCode::CiphertextIgnored as i32,
        "unexpected refusal: {err:#}"
    );

    assert!(!fixture.repo.join("docs/confidential.secret").exists());
    assert!(fixture.repo.join("docs/confidential/notes.md").exists());
}

#[test]
fn test_hide_directory_missing_allowance_exits_72_even_when_established() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("hide-directory-no-allowance", &["notes.md"]);

    // First hide with --keep-plaintext leaves the tree and establishes the
    // ciphertext; commit it so the git index classifies it as established.
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        vec!["docs/confidential".to_string()],
    )
    .expect("first hide");
    let status = std::process::Command::new("git")
        .current_dir(&fixture.repo.path)
        .args(["add", "docs/confidential.secret"])
        .status()
        .unwrap();
    assert!(status.success());
    let status = std::process::Command::new("git")
        .current_dir(&fixture.repo.path)
        .args(["commit", "-m", "add ciphertext"])
        .status()
        .unwrap();
    assert!(status.success());

    // Purge the machine-local allowance record, so the directory has no
    // directory-specific allowance on this machine.
    let repo_id =
        derive_repo_id(&get_remote_push_url(&fixture.repo.path, "origin").unwrap()).unwrap();
    let pin = TrustPinStore::read_pin(&fixture.key_store.path, &repo_id)
        .unwrap()
        .unwrap();
    AllowanceStore::purge(&fixture.key_store.path, &repo_id, &pin, "owner@example.com").unwrap();

    let err = cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("a directory without directory-specific allowance must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnintendedEncryption as i32);

    // Nothing changed: the tree and the established ciphertext survive.
    assert!(fixture.repo.join("docs/confidential/notes.md").exists());
    assert!(fixture.repo.join("docs/confidential.secret").exists());
}

#[cfg(unix)]
#[test]
fn test_hide_directory_shred_failure_leaves_ciphertext_durable() {
    use std::os::unix::fs::PermissionsExt;
    let (fixture, _root, _collab_identity) = dir_hide_fixture(
        "hide-directory-shred-failure",
        &["notes.md", "sub/config.yml"],
    );

    // Make the tree unremovable so shredding fails after the ciphertext
    // write: removing a file needs write permission on its parent.
    // Read and traverse still work, so packing succeeds.
    let tree = fixture.repo.join("docs/confidential");
    let mut perms = fs::metadata(&tree).unwrap().permissions();
    perms.set_mode(0o500);
    fs::set_permissions(&tree, perms).unwrap();

    let err = cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("shredding must fail on an unremovable tree");
    let _ = err;

    // Restore permissions so the fixture can clean up.
    let mut perms = fs::metadata(&tree).unwrap().permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&tree, perms).unwrap();

    // The ciphertext is durably present and a valid age payload.
    let secret = fixture.repo.join("docs/confidential.secret");
    assert!(secret.exists(), "ciphertext must survive a shred failure");
    let ciphertext = fs::read(&secret).unwrap();
    assert!(ciphertext.starts_with(b"age-encryption.org"));
}

#[test]
fn test_rehide_directory_yields_byte_identical_decrypted_payload_but_fresh_ciphertext() {
    let (fixture, _root, collab_identity) =
        dir_hide_fixture("rehide-directory", &["notes.md", "sub/config.yml"]);

    // First hide keeps the tree so it can be re-hidden.
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        vec!["docs/confidential".to_string()],
    )
    .expect("first hide");
    let first = fs::read(fixture.repo.join("docs/confidential.secret")).unwrap();

    // Second hide (default) rewrites the ciphertext and shreds the tree.
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("second hide");
    let second = fs::read(fixture.repo.join("docs/confidential.secret")).unwrap();

    // Unchanged trees produce byte-identical decrypted archive payloads...
    let payload_a = decrypt_with_x25519_private_key(&first, &collab_identity).unwrap();
    let payload_b = decrypt_with_x25519_private_key(&second, &collab_identity).unwrap();
    assert_eq!(
        payload_a, payload_b,
        "decrypted payloads must be byte-identical"
    );
    // ...while age ciphertext bytes differ because encryption uses fresh
    // randomness.
    assert_ne!(
        first, second,
        "fresh randomness must change the ciphertext bytes"
    );

    let archive = parse_directory_archive(&payload_b).unwrap();
    assert_eq!(
        archive_file_paths(&archive),
        vec!["notes.md".to_string(), "sub/config.yml".to_string()]
    );
}

// ---------------------------------------------------------------------------
// Directory reveal: staged extraction and destination guards
// ---------------------------------------------------------------------------

/// Recursively collects staging-directory remnants beneath `root`.
fn staging_remnants_under(root: &Path) -> Vec<PathBuf> {
    let mut remnants = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".veil-staging-"))
                {
                    remnants.push(path.clone());
                }
                remnants.extend(staging_remnants_under(&path));
            }
        }
    }
    remnants
}

/// A raw test tar entry: name bytes, type flag, declared size, data, mode.
type TarEntry = (Vec<u8>, u8, usize, Vec<u8>, u32);

/// A raw tar entry without an explicit mode (mode defaults to 0644/0755).
type RawTarEntry = (Vec<u8>, u8, usize, Vec<u8>);

/// Builds a raw ustar stream (correct checksums, two terminator blocks).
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

fn tar_file_entry(name: &str, data: &[u8]) -> (Vec<u8>, u8, usize, Vec<u8>) {
    (name.as_bytes().to_vec(), b'0', data.len(), data.to_vec())
}

/// Replaces the sibling ciphertext of `docs/confidential` with one that
/// decrypts to the given raw tar bytes (gzipped, then age-encrypted to the
/// given recipient, the principal the test reveals as).
fn plant_archive_secret(fixture: &TestRepo, recipient: &str, entries: &[RawTarEntry]) {
    let with_modes: Vec<TarEntry> = entries
        .iter()
        .map(|(name, kind, size, data)| {
            let mode = if *kind == b'5' { 0o755 } else { 0o644 };
            (name.clone(), *kind, *size, data.clone(), mode)
        })
        .collect();
    let tar = build_tar_with_modes(&with_modes);
    let mut encoder = flate2::GzBuilder::new().write(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, &tar).unwrap();
    let gzipped = encoder.finish().unwrap();

    let keys = vec![parse_x25519_public_key(recipient).unwrap()];
    let ciphertext = encrypt_to_x25519_public_keys(&gzipped, &keys).unwrap();
    fs::write(fixture.repo.join("docs/confidential.secret"), ciphertext).unwrap();
}

#[test]
fn test_reveal_directory_roundtrip_restores_exact_files_modes_and_empty_dirs() {
    let (fixture, _root, _collab_identity) = dir_hide_fixture(
        "reveal-directory-roundtrip",
        &["notes.md", "sub/config.yml", "sub/deep/leaf.txt", "run.sh"],
    );
    // An empty directory must survive hide and be restored by reveal.
    fs::create_dir_all(fixture.repo.join("docs/confidential/sub/empty")).unwrap();
    #[cfg(unix)]
    {
        let status = std::process::Command::new("chmod")
            .arg("+x")
            .arg(fixture.repo.join("docs/confidential/run.sh"))
            .status()
            .unwrap();
        assert!(status.success());
    }

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");
    let secret = fixture.repo.join("docs/confidential.secret");
    assert!(secret.exists());
    assert!(!fixture.repo.join("docs/confidential").exists());

    cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec!["docs/confidential".to_string()],
    )
    .expect("reveal directory");

    let tree = fixture.repo.join("docs/confidential");
    assert_eq!(
        fs::read(tree.join("notes.md")).unwrap(),
        b"notes.md\n",
        "exact file content must be restored"
    );
    assert_eq!(
        fs::read(tree.join("sub/config.yml")).unwrap(),
        b"sub/config.yml\n"
    );
    assert_eq!(
        fs::read(tree.join("sub/deep/leaf.txt")).unwrap(),
        b"sub/deep/leaf.txt\n"
    );
    assert_eq!(fs::read(tree.join("run.sh")).unwrap(), b"run.sh\n");
    assert!(
        tree.join("sub/empty").is_dir(),
        "an empty directory must be restored"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(tree.join("notes.md")).unwrap().mode() & 0o777,
            0o644,
            "mode must be normalized to 0644"
        );
        assert_eq!(
            fs::metadata(tree.join("run.sh")).unwrap().mode() & 0o777,
            0o755,
            "executable files must restore as 0755"
        );
        assert_eq!(
            fs::metadata(tree.join("sub")).unwrap().mode() & 0o777,
            0o755,
            "directories must restore as 0755"
        );
    }

    assert!(
        secret.exists(),
        "reveal must preserve the ciphertext beside the restored tree"
    );
    assert!(
        staging_remnants_under(&fixture.repo.path).is_empty(),
        "no staging directory may remain after reveal"
    );
}

#[test]
fn test_reveal_directory_refuses_existing_destination_untouched() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("reveal-directory-existing-dest", &["notes.md"]);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");

    let destination = fixture.repo.join("docs/confidential");
    fs::create_dir_all(&destination).unwrap();
    fs::write(destination.join("marker"), b"keep").unwrap();

    let err = cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("an existing destination must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);

    assert_eq!(
        fs::read(destination.join("marker")).unwrap(),
        b"keep",
        "the existing destination must be untouched"
    );
    assert!(fixture.repo.join("docs/confidential.secret").exists());
    assert!(
        staging_remnants_under(&fixture.repo.path).is_empty(),
        "no staging directory may remain after the refusal"
    );
}

#[test]
fn test_reveal_directory_refuses_git_tracked_root_or_inner_path_with_43() {
    let (fixture, _root, _collab_identity) = dir_hide_fixture(
        "reveal-directory-git-tracked",
        &["notes.md", "sub/config.yml"],
    );

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");

    // A repository writer commits a file at an archived inner path (the
    // directory root is gitignored, so this is the forced path). Staging
    // the file in the index is enough for `git ls-files` to report it, and
    // the worktree copy is removed again so the reveal destination is
    // absent, exactly the attacker-nominated state.
    let inner = fixture.repo.join("docs/confidential/notes.md");
    fs::create_dir_all(inner.parent().unwrap()).unwrap();
    fs::write(&inner, b"committed source\n").unwrap();
    let status = std::process::Command::new("git")
        .current_dir(&fixture.repo.path)
        .args(["add", "-f", "docs/confidential/notes.md"])
        .status()
        .unwrap();
    assert!(status.success());
    fs::remove_dir_all(fixture.repo.join("docs/confidential")).unwrap();

    let err = cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("a git-tracked destination path must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::PlaintextTracked as i32);

    assert!(!fixture.repo.join("docs/confidential").exists());
    assert!(fixture.repo.join("docs/confidential.secret").exists());
    assert!(
        staging_remnants_under(&fixture.repo.path).is_empty(),
        "no staging directory may remain after the refusal"
    );
}

#[test]
fn test_reveal_directory_malformed_traversal_link_and_special_archives_change_nothing() {
    let cases: Vec<(&str, Vec<RawTarEntry>, u8)> = vec![
        (
            "symlink entry",
            vec![(b"link".to_vec(), b'2', 0, Vec::new())],
            74,
        ),
        (
            "hard link entry",
            vec![(b"link".to_vec(), b'1', 0, Vec::new())],
            74,
        ),
        (
            "char device entry",
            vec![(b"dev".to_vec(), b'3', 0, Vec::new())],
            74,
        ),
        (
            "block device entry",
            vec![(b"dev".to_vec(), b'4', 0, Vec::new())],
            74,
        ),
        (
            "fifo entry",
            vec![(b"fifo".to_vec(), b'6', 0, Vec::new())],
            74,
        ),
        (
            "traversal name",
            vec![tar_file_entry("../escape", b"x")],
            71,
        ),
        (
            "absolute name",
            vec![tar_file_entry("/etc/passwd", b"x")],
            71,
        ),
        (
            "duplicate names",
            vec![tar_file_entry("a", b"one"), tar_file_entry("a", b"two")],
            74,
        ),
    ];

    for (label, entries, expected) in cases {
        let (fixture, _root, collab_identity) =
            dir_hide_fixture("reveal-directory-bad-archive", &["notes.md"]);
        let recipient = x25519_public_key_encoding(&collab_identity);
        cmd_hide(
            &fixture.repo.path,
            "origin",
            &fixture.key_store.path,
            false,
            vec!["docs/confidential".to_string()],
        )
        .expect("hide directory");
        plant_archive_secret(&fixture, &recipient, &entries);

        let err = cmd_reveal(
            &fixture.repo.path,
            "alice@example.com",
            "origin",
            &fixture.key_store.path,
            vec!["docs/confidential".to_string()],
        )
        .expect_err(label);
        assert_eq!(
            exit_code_of(&err),
            i32::from(expected),
            "case `{label}`: unexpected exit for {err:#}"
        );

        assert!(
            !fixture.repo.join("docs/confidential").exists(),
            "case `{label}`: the destination must stay absent"
        );
        assert!(
            fixture.repo.join("docs/confidential.secret").exists(),
            "case `{label}`: the ciphertext must survive"
        );
        assert!(
            staging_remnants_under(&fixture.repo.path).is_empty(),
            "case `{label}`: no staging directory may remain"
        );
    }
}

#[test]
fn test_reveal_directory_staging_failure_leaves_destination_absent_and_no_debris() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("reveal-directory-staging-failure", &["notes.md"]);

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");
    let secret = fixture.repo.join("docs/confidential.secret");
    assert!(secret.exists());

    // Replace the destination's parent with a regular file: the staging
    // publisher refuses a non-directory parent before any write. The
    // sibling ciphertext lives beneath this parent, so this deliberate
    // environment corruption removes it too; the reveal must still leave
    // the destination absent with no staging debris.
    let docs = fixture.repo.join("docs");
    fs::remove_dir_all(&docs).unwrap();
    fs::write(&docs, b"plain parent").unwrap();

    let err = cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec!["docs/confidential".to_string()],
    )
    .expect_err("a non-directory destination parent must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);

    assert!(!fixture.repo.join("docs/confidential").exists());
    assert_eq!(fs::read(&docs).unwrap(), b"plain parent");
    assert!(
        staging_remnants_under(&fixture.repo.path).is_empty(),
        "no staging directory may remain after the failure"
    );
}

#[test]
fn test_reveal_mixed_set_is_all_or_nothing_when_directory_archive_is_invalid() {
    let fixture = TestRepo::new("reveal-mixed-all-or-nothing");
    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");
    fixture.add_file(".env", b"API_KEY=hunter2\n");
    create_dir_tree(&fixture, "docs/confidential", &["notes.md"]);
    cmd_add_file(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "origin",
        &fixture.key_store.path,
    )
    .expect("add-file directory");

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec![".env".to_string(), "docs/confidential".to_string()],
    )
    .expect("hide both");

    // Corrupt the directory archive: a symlink entry makes the archive
    // invalid (exit 74) while the file ciphertext stays valid.
    let recipient = x25519_public_key_encoding(&collab_identity);
    plant_archive_secret(
        &fixture,
        &recipient,
        &[(b"link".to_vec(), b'2', 0, Vec::new())],
    );

    let err = cmd_reveal(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        vec![".env".to_string(), "docs/confidential".to_string()],
    )
    .expect_err("the invalid directory archive must refuse the whole set");
    assert_eq!(exit_code_of(&err), ExitCode::InvalidDirectoryArchive as i32);

    assert!(
        !fixture.repo.join(".env").exists(),
        "no file may be revealed when any member of the set fails"
    );
    assert!(!fixture.repo.join("docs/confidential").exists());
    assert!(fixture.repo.join(".env.secret").exists());
    assert!(fixture.repo.join("docs/confidential.secret").exists());
}

// ---------------------------------------------------------------------------
// Directory export-archive: exact decrypted bytes to a new path
// ---------------------------------------------------------------------------

/// Hides the fixture's tracked directory (default shredding) and returns
/// the sibling ciphertext path and the decrypted archive payload.
fn hide_directory_fixture(
    fixture: &TestRepo,
    collab_identity: &age::x25519::Identity,
) -> (PathBuf, Vec<u8>) {
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");

    let secret = fixture.repo.join("docs/confidential.secret");
    assert!(secret.exists());
    let ciphertext = fs::read(&secret).unwrap();
    let decrypted = decrypt_with_x25519_private_key(&ciphertext, collab_identity).unwrap();
    (secret, decrypted)
}

#[test]
fn test_export_archive_writes_exact_decrypted_bytes_without_materialising_tree() {
    let (fixture, _root, collab_identity) = dir_hide_fixture(
        "export-archive-exact",
        &["notes.md", "sub/config.yml", "sub/deep/leaf.txt"],
    );

    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");
    let secret = fixture.repo.join("docs/confidential.secret");
    assert!(secret.exists());
    let ciphertext = fs::read(&secret).unwrap();
    let decrypted = decrypt_with_x25519_private_key(&ciphertext, &collab_identity).unwrap();
    assert!(parse_directory_archive(&decrypted).is_ok());

    let out_dir = TempDir::new("export-archive-out");
    let out = out_dir.path.join("confidential.tar.gz");

    cmd_export_archive(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        "docs/confidential",
        &out,
    )
    .expect("export-archive");

    let exported = fs::read(&out).unwrap();
    assert_eq!(
        exported, decrypted,
        "exported bytes must equal the decrypted payload byte-for-byte"
    );
    assert!(
        parse_directory_archive(&exported).is_ok(),
        "the exported bytes must be a valid directory archive"
    );

    // No directory is materialised and the ciphertext stays in place.
    assert!(!fixture.repo.join("docs/confidential").exists());
    assert!(secret.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&out).unwrap().mode() & 0o777,
            0o600,
            "the exported file must be mode 0600"
        );
    }
}

#[test]
fn test_export_archive_refuses_existing_output_and_final_symlink() {
    let (fixture, _root, collab_identity) =
        dir_hide_fixture("export-archive-existing", &["notes.md"]);
    let (_secret, _decrypted) = hide_directory_fixture(&fixture, &collab_identity);

    let out_dir = TempDir::new("export-archive-existing-out");
    let out = out_dir.path.join("out.tar.gz");
    fs::write(&out, b"occupied").unwrap();

    let err = cmd_export_archive(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        "docs/confidential",
        &out,
    )
    .expect_err("an existing output must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
    assert_eq!(
        fs::read(&out).unwrap(),
        b"occupied",
        "the existing output must stay untouched"
    );

    #[cfg(unix)]
    {
        let target = out_dir.path.join("target.bin");
        fs::write(&target, b"target").unwrap();
        let link = out_dir.path.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = cmd_export_archive(
            &fixture.repo.path,
            "alice@example.com",
            "origin",
            &fixture.key_store.path,
            "docs/confidential",
            &link,
        )
        .expect_err("a symlink destination must refuse");
        assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink must stay in place"
        );
    }
}

#[test]
fn test_export_archive_refuses_missing_parent() {
    let (fixture, _root, collab_identity) =
        dir_hide_fixture("export-archive-missing-parent", &["notes.md"]);
    let (_secret, _decrypted) = hide_directory_fixture(&fixture, &collab_identity);

    let out_dir = TempDir::new("export-archive-missing-parent-out");
    let out = out_dir.path.join("absent").join("out.tar.gz");

    let err = cmd_export_archive(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        "docs/confidential",
        &out,
    )
    .expect_err("a missing output parent must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
    assert!(!out.exists());
}

#[test]
fn test_export_archive_refuses_a_tracked_file_and_untracked_names() {
    let fixture = TestRepo::new("export-archive-file-kind");
    let (collab_identity, _) = fixture.add_collaborator("alice@example.com");
    fixture.import_identity(&collab_identity, "alice.age");
    fixture.add_file(".env", b"API_KEY=hunter2\n");
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec![".env".to_string()],
    )
    .expect("hide file");
    let out_dir = TempDir::new("export-archive-file-kind-out");
    let out = out_dir.path.join("out.tar.gz");

    let err = cmd_export_archive(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        ".env",
        &out,
    )
    .expect_err("a tracked file must refuse export-archive");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
    assert!(
        format!("{err:#}").contains("file"),
        "the refusal must name the kind: {err:#}"
    );
    assert!(!out.exists());

    // An untracked name refuses with the same path-safety code.
    let err = cmd_export_archive(
        &fixture.repo.path,
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
        "not-tracked",
        &out,
    )
    .expect_err("an untracked name must refuse");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
    assert!(!out.exists());
}

#[test]
fn test_export_archive_warns_for_in_repo_unignored_output_and_is_silent_when_ignored() {
    let (fixture, _root, collab_identity) =
        dir_hide_fixture("export-archive-ignore-warn", &["notes.md"]);
    hide_directory_fixture(&fixture, &collab_identity);

    // Output inside the repository, not gitignored: warning on stderr with
    // error code 41, exit 0, and ignore rules are not rewritten.
    let unignored = run_cli(
        &fixture,
        &[
            "export-archive",
            "docs/confidential",
            "dump.tar.gz",
            "--email",
            "alice@example.com",
        ],
    );
    assert!(unignored.status.success());
    let stderr = String::from_utf8_lossy(&unignored.stderr);
    assert!(
        stderr.contains("error code 41"),
        "an unignored in-repo output must warn: {stderr}"
    );
    assert!(fixture.repo.join("dump.tar.gz").exists());
    let gitignore = fs::read_to_string(fixture.repo.join(".gitignore")).unwrap();
    assert!(
        !gitignore.contains("dump.tar.gz"),
        "export-archive must never rewrite ignore rules: {gitignore}"
    );

    // Once the output name is gitignored, the same export is silent.
    fs::remove_file(fixture.repo.join("dump.tar.gz")).unwrap();
    fs::write(
        fixture.repo.join(".gitignore"),
        format!("{gitignore}dump.tar.gz\n"),
    )
    .unwrap();
    let ignored = run_cli(
        &fixture,
        &[
            "export-archive",
            "docs/confidential",
            "dump.tar.gz",
            "--email",
            "alice@example.com",
        ],
    );
    assert!(ignored.status.success());
    assert!(
        String::from_utf8_lossy(&ignored.stderr).is_empty(),
        "a gitignored output must not warn: {}",
        String::from_utf8_lossy(&ignored.stderr)
    );
    assert!(fixture.repo.join("dump.tar.gz").exists());
}

// ---------------------------------------------------------------------------
// Directory changes: deterministic archive comparison and inner-path reports
// ---------------------------------------------------------------------------

fn hide_directory_keeping_plaintext(fixture: &TestRepo) {
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        true,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory while retaining plaintext");
}

#[test]
fn test_changes_directory_unchanged_is_silent() {
    let (fixture, _root, _collab_identity) = dir_hide_fixture(
        "changes-directory-unchanged",
        &["notes.md", "sub/config.yml"],
    );
    hide_directory_keeping_plaintext(&fixture);

    let output = run_cli(
        &fixture,
        &[
            "changes",
            "docs/confidential",
            "--email",
            "alice@example.com",
        ],
    );
    assert!(
        output.status.success(),
        "changes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "unchanged trees must be silent");
    assert!(String::from_utf8_lossy(&output.stderr).contains("0 files with changes"));
}

#[test]
fn test_changes_directory_reports_inner_added_removed_and_changed_paths() {
    let (fixture, _root, _collab_identity) = dir_hide_fixture(
        "changes-directory-paths",
        &["keep.md", "remove.md", "sub/change.md"],
    );
    hide_directory_keeping_plaintext(&fixture);
    fs::remove_file(fixture.repo.join("docs/confidential/remove.md")).unwrap();
    fs::write(fixture.repo.join("docs/confidential/added.md"), b"new\n").unwrap();
    fs::write(
        fixture.repo.join("docs/confidential/sub/change.md"),
        b"edited\n",
    )
    .unwrap();

    let changed = cmd_changes(
        &fixture.repo.path,
        vec!["docs/confidential".to_string()],
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    )
    .expect("changes");
    assert_eq!(
        changed,
        vec![
            PathBuf::from("docs/confidential/added.md"),
            PathBuf::from("docs/confidential/remove.md"),
            PathBuf::from("docs/confidential/sub/change.md"),
        ]
    );

    let output = run_cli(
        &fixture,
        &[
            "changes",
            "docs/confidential",
            "--email",
            "alice@example.com",
        ],
    );
    assert!(
        output.status.success(),
        "changes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("added: docs/confidential/added.md"),
        "{stdout}"
    );
    assert!(
        stdout.contains("removed: docs/confidential/remove.md"),
        "{stdout}"
    );
    assert!(
        stdout.contains("changed: docs/confidential/sub/change.md"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("keep.md"),
        "unchanged paths stay silent: {stdout}"
    );
}

#[test]
fn test_changes_directory_binary_inner_file_does_not_dump_contents() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("changes-directory-binary", &["payload.bin"]);
    fs::write(
        fixture.repo.join("docs/confidential/payload.bin"),
        b"old\0payload",
    )
    .unwrap();
    hide_directory_keeping_plaintext(&fixture);
    fs::write(
        fixture.repo.join("docs/confidential/payload.bin"),
        b"new\0payload-secret-bytes",
    )
    .unwrap();

    let output = run_cli(
        &fixture,
        &[
            "changes",
            "docs/confidential",
            "--email",
            "alice@example.com",
        ],
    );
    assert!(
        output.status.success(),
        "changes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("changed: docs/confidential/payload.bin"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("payload-secret-bytes"),
        "binary content must not be dumped: {stdout}"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("1 files with changes"));
}

#[test]
fn test_changes_directory_hidden_plaintext_is_skipped_as_absent() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("changes-directory-hidden", &["notes.md"]);
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");
    assert!(!fixture.repo.join("docs/confidential").exists());

    let output = run_cli(&fixture, &["changes", "--email", "alice@example.com"]);
    assert!(
        output.status.success(),
        "changes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "absent plaintext has no diff data"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not present on disk because it is hidden: docs/confidential"),
        "{stderr}"
    );
    assert!(stderr.contains("0 files with changes"), "{stderr}");
}

#[test]
fn test_cat_refuses_a_tracked_directory() {
    let (fixture, _root, _collab_identity) =
        dir_hide_fixture("cat-directory-file-only", &["notes.md"]);
    cmd_hide(
        &fixture.repo.path,
        "origin",
        &fixture.key_store.path,
        false,
        vec!["docs/confidential".to_string()],
    )
    .expect("hide directory");

    let err = cmd_cat(
        &fixture.repo.path,
        "docs/confidential",
        "alice@example.com",
        "origin",
        &fixture.key_store.path,
    )
    .expect_err("cat must refuse a tracked directory");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
    assert!(
        format!("{err:#}").contains("file-only"),
        "the refusal must say cat is file-only: {err:#}"
    );
    assert!(
        format!("{err:#}").contains("export-archive"),
        "the refusal must direct the operator to export-archive: {err:#}"
    );
}
