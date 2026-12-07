//! Which crate owns a file when one package's directory holds another's.
//!
//! A workspace root that is also a package contains every member directory.
//! Cargo stops a package at the first directory that holds its own
//! `Cargo.toml`, so a member's files belong to the member alone, and each file
//! is indexed under exactly one crate.

use std::fs;

use pedant_mcp::index::WorkspaceIndex;

use crate::project_fixture::build_project_workspace;
use crate::reindex_support::assert_reindexed;

/// The member's non-Rust source, with a network import the index records.
const MEMBER_SCRIPT: &str = "crates/member/scripts/fetch.py";

/// Names of the indexed crates whose file set holds `key`.
fn owners_of<'a>(index: &'a WorkspaceIndex, key: &str) -> Box<[&'a str]> {
    index
        .crate_names()
        .filter(|name| {
            index
                .crate_files(name)
                .is_some_and(|mut files| files.any(|(path, _)| path == key))
        })
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

#[test]
fn member_non_rust_source_is_indexed_only_under_the_member() {
    let tmp = build_project_workspace();
    let script = tmp.path().join(MEMBER_SCRIPT);
    let parent = script.parent().expect("the script path has a parent");
    fs::create_dir_all(parent).unwrap();
    fs::write(&script, "import requests\n").unwrap();
    let key = script.to_string_lossy().into_owned();

    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    assert_eq!(
        &*owners_of(&index, &key),
        ["member"],
        "the member's script belongs to the member alone, not also to the root package"
    );
}

/// A non-Rust source at each place the project fixture can hold one, and the
/// crates that own it. An excluded package and a path dependency that no
/// member list names are packages of their own, so the root package does not
/// take their files, and neither is a crate the index holds.
const OWNERSHIP_ROWS: [(&str, &[&str]); 4] = [
    ("scripts/root_tool.py", &["root-app"]),
    (MEMBER_SCRIPT, &["member"]),
    ("crates/skipped/scripts/tool.py", &[]),
    ("vendor/helper/scripts/tool.py", &[]),
];

/// Write every [`OWNERSHIP_ROWS`] script into a fresh project fixture.
fn project_with_scripts() -> tempfile::TempDir {
    let tmp = build_project_workspace();
    for (relative, _) in OWNERSHIP_ROWS {
        let script = tmp.path().join(relative);
        let parent = script.parent().expect("the script path has a parent");
        fs::create_dir_all(parent).unwrap();
        fs::write(&script, "import requests\n").unwrap();
    }
    tmp
}

#[test]
fn non_rust_source_belongs_to_the_package_cargo_puts_it_in() {
    let tmp = project_with_scripts();
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    for (relative, owners) in OWNERSHIP_ROWS {
        let key = tmp.path().join(relative).to_string_lossy().into_owned();
        assert_eq!(&*owners_of(&index, &key), owners, "{relative} at startup");
    }

    // A reindex reads the same package boundary the startup walk does.
    for (relative, owners) in OWNERSHIP_ROWS {
        let script = tmp.path().join(relative);
        assert_reindexed(&mut index, &script);
        let key = script.to_string_lossy().into_owned();
        assert_eq!(
            &*owners_of(&index, &key),
            owners,
            "{relative} after a reindex"
        );
    }
}
