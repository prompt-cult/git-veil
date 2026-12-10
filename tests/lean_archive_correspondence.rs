#![cfg(not(windows))]

//! Compare every pure archive validator and directory gate result with
//! freshly evaluated Lean model output (`formal/DirectoryArchiveTable.lean`
//! mirrors `formal/GitVeil/DirectoryArchive.lean`). Requires the Lean
//! toolchain pinned in formal/lean-toolchain.

#[path = "../src/archive_valid.rs"]
mod archive_valid;

#[path = "../src/gates.rs"]
#[allow(dead_code)]
mod gates;

use archive_valid::{ArchiveEntryModel, EntryKind};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

fn bit(value: bool) -> u8 {
    u8::from(value)
}

/// Serializes Lean and Rust table runs: both correspondence tests build
/// the same formal project, so they take an exclusive flock on a lock
/// file in target/ while running Lake.
fn lock_lean_build() -> fs::File {
    use std::os::unix::io::AsRawFd;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&dir).expect("create target directory for the Lean lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".lean-build.lock"))
        .expect("open the Lean build lock");
    unsafe {
        libc::flock(lock.as_raw_fd(), libc::LOCK_EX);
    }
    lock
}

fn enc_comp(component: &str) -> String {
    match component {
        "" => "0".to_owned(),
        "." => "1".to_owned(),
        ".." => "2".to_owned(),
        other => other.to_owned(),
    }
}

fn enc_path(path: &[String]) -> String {
    if path.is_empty() {
        "-".to_owned()
    } else {
        path.iter()
            .map(|component| enc_comp(component))
            .collect::<Vec<_>>()
            .join("/")
    }
}

type Triple = (Vec<String>, EntryKind, u64);

fn model(triples: &[Triple]) -> Vec<ArchiveEntryModel> {
    triples
        .iter()
        .map(|(path, kind, size)| ArchiveEntryModel {
            path: path.clone(),
            kind: *kind,
            executable: false,
            size: *size,
        })
        .collect()
}

#[test]
fn every_archive_validator_and_directory_gate_matches_lean() {
    let _lock = lock_lean_build();
    let formal = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("formal");
    let build = Command::new("lake")
        .arg("build")
        .current_dir(&formal)
        .output()
        .expect("lake is required for the Lean correspondence test");
    assert!(
        build.status.success(),
        "lake build failed:\n{}\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let output = Command::new("lake")
        .args(["env", "lean", "--run", "DirectoryArchiveTable.lean"])
        .current_dir(&formal)
        .output()
        .expect("could not evaluate Lean directory archive table");
    assert!(
        output.status.success(),
        "Lean directory archive table failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let table = String::from_utf8(output.stdout).expect("Lean output must be UTF-8");
    let mut lean = BTreeMap::new();
    for line in table.lines() {
        let (cell, result) = line.rsplit_once(' ').expect("malformed Lean table row");
        assert!(
            lean.insert(cell.to_owned(), result.to_owned()).is_none(),
            "duplicate Lean cell: {cell}"
        );
    }
    assert_eq!(lean.len(), 1627);

    let mut rust = BTreeMap::new();

    // comp rows: the full component universe.
    for component in ["", ".", "..", "a", "x"] {
        rust.insert(
            format!("comp {}", enc_comp(component)),
            bit(archive_valid::safe_component(component)).to_string(),
        );
    }

    // path rows: all component lists of length <= 2 over the alphabet.
    let alphabet: [&str; 4] = ["", ".", "..", "a"];
    let mut paths: Vec<Vec<String>> = vec![vec![]];
    for component in alphabet {
        paths.push(vec![component.to_owned()]);
    }
    for left in alphabet {
        for right in alphabet {
            paths.push(vec![left.to_owned(), right.to_owned()]);
        }
    }
    for path in &paths {
        rust.insert(
            format!("path {}", enc_path(path)),
            bit(archive_valid::safe_path(path)).to_string(),
        );
    }

    // prefix rows: all ordered pairs of length <= 1 lists.
    let mut short: Vec<Vec<String>> = vec![vec![]];
    for component in alphabet {
        short.push(vec![component.to_owned()]);
    }
    for left in &short {
        for right in &short {
            rust.insert(
                format!("prefix {} {}", enc_path(left), enc_path(right)),
                bit(archive_valid::is_prefix(left, right)).to_string(),
            );
        }
    }

    // manifest rows: the battery of typed manifests.
    let manifest_cases: Vec<(&str, Vec<Triple>)> = vec![
        ("m-empty", vec![]),
        ("m-one", vec![(vec!["a".into()], EntryKind::File, 0)]),
        ("m-dir", vec![(vec!["a".into()], EntryKind::Directory, 0)]),
        (
            "m-twofiles",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["b".into()], EntryKind::File, 0),
            ],
        ),
        (
            "m-dirchild",
            vec![
                (vec!["a".into()], EntryKind::Directory, 0),
                (vec!["a".into(), "b".into()], EntryKind::File, 0),
            ],
        ),
        (
            "m-filedir",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["a".into(), "b".into()], EntryKind::Directory, 0),
            ],
        ),
        (
            "m-dup",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["a".into()], EntryKind::Directory, 0),
            ],
        ),
        (
            "m-dotdir",
            vec![
                (vec!["a".into()], EntryKind::Directory, 0),
                (vec![".".into()], EntryKind::File, 0),
            ],
        ),
        (
            "m-traverse",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["..".into()], EntryKind::Directory, 0),
            ],
        ),
    ];
    for (name, triples) in manifest_cases {
        let entries = model(&triples);
        rust.insert(
            format!("manifest {name}"),
            bit(archive_valid::valid_manifest(&entries)).to_string(),
        );
    }

    // entry rows: the battery of single archive entries.
    let entry_cases: Vec<(&str, Triple)> = vec![
        ("e-file", (vec!["a".into()], EntryKind::File, 0)),
        ("e-dir", (vec!["a".into()], EntryKind::Directory, 0)),
        ("e-sym", (vec!["a".into()], EntryKind::Symlink, 1)),
        ("e-special", (vec!["a".into()], EntryKind::Special, 1)),
        (
            "e-traverse",
            (
                vec!["..".into(), "etc".into(), "passwd".into()],
                EntryKind::File,
                1,
            ),
        ),
        ("e-dot", (vec![".".into()], EntryKind::File, 0)),
        ("e-dotdot", (vec!["..".into()], EntryKind::File, 0)),
        (
            "e-emptycomp",
            (vec!["a".into(), "".into()], EntryKind::File, 0),
        ),
        ("e-empty", (vec![], EntryKind::File, 0)),
    ];
    for (name, triple) in entry_cases {
        let entries = model(&[triple]);
        rust.insert(
            format!("entry {name}"),
            bit(archive_valid::valid_archive_entry(&entries[0])).to_string(),
        );
    }

    // resource rows: the entry-count and byte boundary battery.
    let resource_rows: Vec<(usize, u64)> = vec![
        (0, 0),
        (1, 0),
        (100_000, 0),
        (100_001, 0),
        (0, 268_435_456),
        (1, 268_435_456),
        (2, 268_435_456),
        (0, 268_435_457),
        (1, 268_435_457),
        (2, 268_435_457),
    ];
    for (len, total) in resource_rows {
        rust.insert(
            format!("resource {len} {total}"),
            bit(archive_valid::within_archive_resource_limits(len, total)).to_string(),
        );
    }

    // archive rows: the battery of full archives.
    let archive_cases: Vec<(&str, Vec<Triple>)> = vec![
        ("a-empty", vec![]),
        ("a-one", vec![(vec!["a".into()], EntryKind::File, 0)]),
        ("a-dir", vec![(vec!["a".into()], EntryKind::Directory, 0)]),
        (
            "a-nested",
            vec![
                (vec!["a".into()], EntryKind::Directory, 0),
                (vec!["a".into(), "b".into()], EntryKind::File, 0),
            ],
        ),
        (
            "a-twodirs",
            vec![
                (vec!["a".into()], EntryKind::Directory, 0),
                (vec!["b".into()], EntryKind::Directory, 0),
            ],
        ),
        (
            "a-collide",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["a".into(), "b".into()], EntryKind::File, 0),
            ],
        ),
        (
            "a-dup",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["a".into()], EntryKind::File, 0),
            ],
        ),
        (
            "a-dupkinds",
            vec![
                (vec!["a".into()], EntryKind::File, 0),
                (vec!["a".into()], EntryKind::Directory, 0),
            ],
        ),
        ("a-sym", vec![(vec!["a".into()], EntryKind::Symlink, 1)]),
        ("a-traverse", vec![(vec!["..".into()], EntryKind::File, 1)]),
        (
            "a-oversized",
            vec![(vec!["a".into()], EntryKind::File, 268_435_457)],
        ),
        (
            "a-limit-exact",
            vec![(vec!["a".into()], EntryKind::File, 268_435_456)],
        ),
    ];
    for (name, triples) in archive_cases {
        let entries = model(&triples);
        rust.insert(
            format!("archive {name}"),
            bit(archive_valid::valid_archive(&entries)).to_string(),
        );
    }

    // directory gate cells: all 2^9 states, in the same bit order as the
    // Lean table (securityOk ... outputPresent, least significant first).
    for i in 0..512u32 {
        let bits = [
            i % 2 == 1,
            (i / 2) % 2 == 1,
            (i / 4) % 2 == 1,
            (i / 8) % 2 == 1,
            (i / 16) % 2 == 1,
            (i / 32) % 2 == 1,
            (i / 64) % 2 == 1,
            (i / 128) % 2 == 1,
            (i / 256) % 2 == 1,
        ];
        let cell = gates::DirectoryCell {
            security_ok: bits[0],
            directory_allowed: bits[1],
            plaintext_present: bits[2],
            ciphertext_present: bits[3],
            archive_valid: bits[4],
            resource_ok: bits[5],
            destination_present: bits[6],
            git_tracked: bits[7],
            output_present: bits[8],
        };
        let key = bits
            .iter()
            .map(|b| bit(*b).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        rust.insert(
            format!("hide {key}"),
            bit(gates::directory_hide_gate(&cell)).to_string(),
        );
        rust.insert(
            format!("reveal {key}"),
            bit(gates::directory_reveal_gate(&cell)).to_string(),
        );
        rust.insert(
            format!("export {key}"),
            bit(gates::directory_export_gate(&cell)).to_string(),
        );
    }

    assert_eq!(rust.len(), 1627);
    assert_eq!(lean, rust, "Lean and Rust directory archive tables differ");
}
