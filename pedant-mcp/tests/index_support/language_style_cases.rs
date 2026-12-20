//! The index judges Go, Python, and Bash style beside their capabilities. A Go
//! or Python file the grammar cannot read, and a Bash file it reads in part,
//! stay indexed and are marked degraded with the reason.

use std::fs;
use std::path::Path;

use pedant_mcp::index::WorkspaceIndex;

use crate::reindex_support::assert_reindexed;
use crate::workspace_fixtures::write_file;

/// An `if` nested in an `if`, in each language.
const GO: &str = "package a\nfunc f(a, b bool) {\n\tif a {\n\t\tif b {\n\t\t\tg()\n\t\t}\n\t}\n}\n";
const PYTHON: &str = "def f(a, b):\n    if a:\n        if b:\n            g()\n";
const BASH: &str = "if a; then\n  if b; then c; fi\nfi\n";

/// Two numbered here-strings on one loop: valid Bash that the grammar cannot
/// read.
const UNREAD: &str =
    "while read x; do\n  if y; then\n    if z; then w; fi\n  fi\ndone <<< \"$a\" 3<<< \"$b\"\n";

/// A crate holding Go, Python, and Bash tools beside its Rust source.
fn make_language_workspace() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    for directory in ["src", "tools"] {
        fs::create_dir_all(tmp.path().join(directory)).unwrap();
    }
    write_file(
        &tmp.path().join("Cargo.toml"),
        "[package]\nname = \"language-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&tmp.path().join("src/lib.rs"), "pub fn rust_side() {}\n");
    let files = [
        ("tools/a.go", GO.to_owned()),
        ("tools/b.py", PYTHON.to_owned()),
        ("tools/c.sh", BASH.to_owned()),
        ("tools/broken.go", "package a\nfunc f( {\n".to_owned()),
        ("tools/broken.py", "def f(:\n".to_owned()),
        ("tools/partly.sh", format!("{UNREAD}{BASH}")),
    ];
    for (relative, contents) in files {
        write_file(&tmp.path().join(relative), &contents);
    }
    tmp
}

/// The `(code, line, column)` of each violation the index holds for `path`.
fn violations(index: &WorkspaceIndex, path: &Path) -> Vec<(&'static str, usize, usize)> {
    let key = path.to_string_lossy();
    let result = index
        .file_result(&key)
        .unwrap_or_else(|| panic!("{key} must be indexed"));
    result
        .violations
        .iter()
        .map(|v| (v.violation_type.code(), v.line, v.column))
        .collect()
}

/// Why the index marks `path` degraded, if it does.
fn degraded_reason(index: &WorkspaceIndex, path: &Path) -> Option<String> {
    let key = path.to_string_lossy();
    index
        .crate_degraded_files("language-crate")
        .expect("the crate is indexed")
        .find(|(degraded, _)| *degraded == key)
        .map(|(_, reason)| reason.to_owned())
}

#[test]
fn index_judges_go_python_and_bash_style() {
    let tmp = make_language_workspace();
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let expected = [
        ("tools/a.go", ("nested-if", 4, 3)),
        ("tools/b.py", ("nested-if", 3, 9)),
        ("tools/c.sh", ("nested-if", 2, 3)),
    ];
    for (relative, finding) in expected {
        let path = tmp.path().join(relative);
        assert_eq!(violations(&index, &path), [finding], "{relative}");
        assert!(!index.is_degraded(&path), "{relative}");
    }
}

#[test]
fn unreadable_go_and_python_are_degraded_and_kept() {
    let tmp = make_language_workspace();
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    for (relative, reason) in [
        ("tools/broken.go", "Go syntax error at 2:"),
        ("tools/broken.py", "Python syntax error at 1:"),
    ] {
        let path = tmp.path().join(relative);
        assert_eq!(violations(&index, &path), [], "{relative}");
        let found = degraded_reason(&index, &path);
        assert!(
            found.as_deref().is_some_and(|found| found.contains(reason)),
            "{relative}: {found:?}"
        );
    }
}

#[test]
fn partly_read_bash_is_judged_and_degraded() {
    let tmp = make_language_workspace();
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let path = tmp.path().join("tools/partly.sh");
    assert_eq!(violations(&index, &path), [("nested-if", 7, 3)]);
    let found = degraded_reason(&index, &path);
    assert!(
        found
            .as_deref()
            .is_some_and(|found| found.ends_with("at lines 1-5")),
        "{found:?}"
    );
}

#[test]
fn a_script_that_cannot_be_decoded_is_degraded_and_the_rest_is_served() {
    let tmp = make_language_workspace();
    let latin = tmp.path().join("tools/latin");
    fs::write(&latin, b"#!/bin/sh\necho caf\xe9\n").unwrap();
    let index = WorkspaceIndex::build(tmp.path(), None)
        .expect("one file that cannot be read does not fail the index");
    assert!(index.is_degraded(&latin), "the read failure is stated");
    let beside = tmp.path().join("tools/a.go");
    assert_eq!(violations(&index, &beside), [("nested-if", 4, 3)]);
}

#[test]
fn a_fixed_file_loses_its_degraded_mark() {
    let tmp = make_language_workspace();
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    for (relative, fixed) in [
        ("tools/broken.go", "package a\nfunc f() {}\n"),
        ("tools/broken.py", "def f():\n    pass\n"),
        ("tools/partly.sh", BASH),
    ] {
        let path = tmp.path().join(relative);
        assert!(index.is_degraded(&path), "{relative}");
        write_file(&path, fixed);
        assert_reindexed(&mut index, &path);
        assert!(!index.is_degraded(&path), "{relative}");
    }
}
