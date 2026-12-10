//! The typed tracked manifest (RFC 8927 JTD-validated shape, typed
//! file/directory entries, and the uniqueness/overlap/kind invariants).

use git_veil::{exit_code_of, ExitCode, TrackedFiles, TrackedKind};
use std::fs;
use std::path::{Path, PathBuf};

fn write_manifest(dir: &Path, json: &str) -> PathBuf {
    let path = dir.join("tracked.json");
    fs::write(&path, json).unwrap();
    path
}

#[test]
fn legacy_string_entries_load_as_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_manifest(dir.path(), r#"{"files":["a","sub/b"]}"#);
    let tracked = TrackedFiles::load(&path).unwrap();
    assert_eq!(tracked.len(), 2);
    assert_eq!(tracked.kind_of(Path::new("a")), Some(TrackedKind::File));
    assert_eq!(tracked.kind_of(Path::new("sub/b")), Some(TrackedKind::File));
    assert!(tracked.contains(Path::new("a")));
    assert!(!tracked.contains(Path::new("c")));
}

#[test]
fn typed_entries_round_trip_through_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tracked.json");
    let mut tracked = TrackedFiles::default();
    tracked.add_file(PathBuf::from("a")).unwrap();
    tracked.add_directory(PathBuf::from("docs")).unwrap();

    tracked.save(&path).unwrap();

    // File entries keep the legacy string form; directory entries are
    // typed objects. No data migration: the saved shape is the
    // compatibility target.
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let files = value.get("files").unwrap().as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0], serde_json::json!("a"));
    assert_eq!(
        files[1],
        serde_json::json!({"path": "docs", "kind": "directory"})
    );

    let reloaded = TrackedFiles::load(&path).unwrap();
    assert_eq!(reloaded.entries, tracked.entries);
    assert_eq!(
        reloaded.kind_of(Path::new("docs")),
        Some(TrackedKind::Directory)
    );
}

#[test]
fn missing_kind_defaults_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_manifest(
        dir.path(),
        r#"{"files":["a",{"path":"b"},{"path":"c","kind":"file"}]}"#,
    );
    let tracked = TrackedFiles::load(&path).unwrap();
    for name in ["a", "b", "c"] {
        assert_eq!(
            tracked.kind_of(Path::new(name)),
            Some(TrackedKind::File),
            "{name} must default to a file entry"
        );
    }
}

#[test]
fn malformed_typed_entries_are_refused_with_75() {
    let cases = [
        // unknown top-level key
        r#"{"files":[],"extra":1}"#,
        // missing files array
        r#"{}"#,
        // entry is not a string or object
        r#"{"files":[42]}"#,
        // object entry missing path
        r#"{"files":[{"kind":"file"}]}"#,
        // path is not a string
        r#"{"files":[{"path":42}]}"#,
        // bogus kind
        r#"{"files":[{"path":"a","kind":"symlink"}]}"#,
        // unknown entry key
        r#"{"files":[{"path":"a","bogus":1}]}"#,
    ];
    for json in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(dir.path(), json);
        let err = TrackedFiles::load(&path).expect_err(json);
        assert_eq!(
            exit_code_of(&err),
            ExitCode::InvalidManifest as i32,
            "{json}"
        );
    }
}

#[test]
fn duplicate_paths_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dup = r#"{"files":["a","a"]}"#;
    let err = TrackedFiles::load(&write_manifest(dir.path(), dup)).expect_err(dup);
    assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
    assert!(format!("{err:#}").contains("duplicate"));

    let mut tracked = TrackedFiles::default();
    tracked.add_file(PathBuf::from("a")).unwrap();
    let err = tracked
        .add_file(PathBuf::from("a"))
        .expect_err("duplicate add");
    assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
    assert!(format!("{err:#}").contains("already tracked"));
}

#[test]
fn ancestor_descendant_overlap_is_refused() {
    for json in [r#"{"files":["a","a/b"]}"#, r#"{"files":["a/b","a"]}"#] {
        let dir = tempfile::tempdir().unwrap();
        let err = TrackedFiles::load(&write_manifest(dir.path(), json)).expect_err(json);
        assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
        assert!(format!("{err:#}").contains("overlapping"));
    }

    let mut tracked = TrackedFiles::default();
    tracked.add_directory(PathBuf::from("docs")).unwrap();
    let err = tracked
        .add_file(PathBuf::from("docs/guide.md"))
        .expect_err("descendant add");
    assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
    assert!(format!("{err:#}").contains("overlaps"));
}

#[test]
fn kind_change_requires_remove_then_add() {
    let mut tracked = TrackedFiles::default();
    tracked.add_file(PathBuf::from("secrets")).unwrap();
    let err = tracked
        .add_directory(PathBuf::from("secrets"))
        .expect_err("in-place kind change");
    assert_eq!(exit_code_of(&err), ExitCode::InvalidManifest as i32);
    assert!(format!("{err:#}").contains("remove-file then add-file"));

    assert!(tracked.remove(Path::new("secrets")));
    assert!(!tracked.remove(Path::new("secrets")));
    tracked.add_directory(PathBuf::from("secrets")).unwrap();
    assert_eq!(
        tracked.kind_of(Path::new("secrets")),
        Some(TrackedKind::Directory)
    );
}

#[test]
fn unsafe_path_in_manifest_is_refused_with_71() {
    for json in [
        r#"{"files":["../escape"]}"#,
        r#"{"files":["/absolute"]}"#,
        r#"{"files":[""]}"#,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let err = TrackedFiles::load(&write_manifest(dir.path(), json)).expect_err(json);
        assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32, "{json}");
    }

    let mut tracked = TrackedFiles::default();
    let err = tracked
        .add_file(PathBuf::from("../escape"))
        .expect_err("unsafe add");
    assert_eq!(exit_code_of(&err), ExitCode::UnsafePath as i32);
}

#[test]
fn empty_manifest_saves_as_empty_files_array() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tracked.json");
    TrackedFiles::default().save(&path).unwrap();
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(value, serde_json::json!({"files": []}));
    assert!(TrackedFiles::load(&path).unwrap().is_empty());
}
