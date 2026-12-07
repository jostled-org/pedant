//! Incremental reindexing: a changed file, a new file, a removed file, and the
//! gate verdicts each of those has to leave correct.

use std::fs;

use pedant_mcp::index::WorkspaceIndex;
use pedant_types::Capability;

use crate::reindex_support::{assert_reindexed, only_failure};
use crate::workspace_fixtures::{make_module_named_build_workspace, make_nested_workspace};
use crate::writable_fixture::copy_fixture_to_temp;

// ---------------------------------------------------------------------------
// 4.T1: file change triggers reindex
// ---------------------------------------------------------------------------

#[test]
fn test_file_change_triggers_reindex() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    // lib-a/src/lib.rs has std::net — verify Network present
    let profile = index.crate_profile("lib-a").expect("lib-a not indexed");
    assert!(
        profile.capabilities().contains(&Capability::Network),
        "expected Network before change"
    );

    // Remove the std::net import from lib.rs
    let lib_rs = tmp.path().join("lib-a/src/lib.rs");
    fs::write(&lib_rs, "pub fn placeholder() {}\n").unwrap();
    assert_reindexed(&mut index, &lib_rs);

    // Also clear build.rs (it has reqwest which contributes Network)
    let build_rs = tmp.path().join("lib-a/build.rs");
    fs::write(
        &build_rs,
        "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n",
    )
    .unwrap();
    assert_reindexed(&mut index, &build_rs);

    // Clear the non-Rust network sources: the Python script's `import
    // requests` and the package.json postinstall hook. Each must exist, or the
    // final assertion would pass without this setup having happened.
    for relative in ["lib-a/scripts/fetch_data.py", "lib-a/package.json"] {
        let path = tmp.path().join(relative);
        assert!(path.is_file(), "the fixture must hold {relative}");
        fs::write(&path, "{}\n").unwrap();
        assert_reindexed(&mut index, &path);
    }

    let profile = index.crate_profile("lib-a").expect("lib-a not indexed");
    assert!(
        !profile.capabilities().contains(&Capability::Network),
        "expected Network gone after removing all network imports"
    );
}

// ---------------------------------------------------------------------------
// 4.T2: new file added to index
// ---------------------------------------------------------------------------

#[test]
fn test_new_file_added_to_index() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    // Add a new file with std::fs import to lib-a
    let new_file = tmp.path().join("lib-a/src/extra.rs");
    fs::write(
        &new_file,
        "use std::fs;\npub fn read_it() -> std::io::Result<String> { fs::read_to_string(\"x\") }\n",
    )
    .unwrap();

    assert_reindexed(&mut index, &new_file);

    let profile = index.crate_profile("lib-a").expect("lib-a not indexed");
    assert!(
        profile.capabilities().contains(&Capability::FileRead),
        "expected FileRead after adding file with std::fs"
    );
}

// ---------------------------------------------------------------------------
// 4.T3: file deleted from index
// ---------------------------------------------------------------------------

#[test]
fn test_file_deleted_from_index() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    // lib-a/src/other.rs has std::fs — verify FileRead present
    let profile = index.crate_profile("lib-a").expect("lib-a not indexed");
    assert!(
        profile.capabilities().contains(&Capability::FileRead),
        "expected FileRead before delete"
    );

    // Delete other.rs (sole source of FileRead)
    let other_rs = tmp.path().join("lib-a/src/other.rs");
    fs::remove_file(&other_rs).unwrap();
    index.remove_file(&other_rs);

    let profile = index.crate_profile("lib-a").expect("lib-a not indexed");
    assert!(
        !profile.capabilities().contains(&Capability::FileRead),
        "expected FileRead gone after deleting other.rs"
    );
}

/// Every path the index marks degraded in `lib-a`.
fn degraded(index: &WorkspaceIndex) -> Vec<String> {
    index
        .crate_degraded_files("lib-a")
        .expect("lib-a not indexed")
        .map(|(path, _)| path.to_owned())
        .collect()
}

/// A directory that left the tree takes every result below it out of the
/// index, and its degraded marks with them, but not a sibling whose name
/// merely starts with the directory's name.
#[test]
fn removing_a_directory_drops_every_file_below_it_and_no_sibling() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let nested = tmp.path().join("lib-a/src/nested");
    let below = nested.join("deep/a.rs");
    let beside = tmp.path().join("lib-a/src/nested0.rs");
    let unreadable = nested.join("b.rs");
    fs::create_dir_all(below.parent().unwrap()).unwrap();
    fs::write(&below, "pub fn a() {}\n").unwrap();
    fs::write(&beside, "pub fn b() {}\n").unwrap();
    assert_reindexed(&mut index, &below);
    assert_reindexed(&mut index, &beside);
    fs::write(&unreadable, b"\xff\xfe\n").unwrap();
    let error = only_failure(index.reindex_files(std::slice::from_ref(&unreadable)));
    index.mark_file_degraded(&unreadable, &error);
    assert!(index.file_result(&below.to_string_lossy()).is_some());
    assert!(degraded(&index).contains(&unreadable.to_string_lossy().into_owned()));

    index.remove_file(&nested);

    assert!(
        index.file_result(&below.to_string_lossy()).is_none(),
        "a file below the removed directory stays indexed"
    );
    assert!(
        degraded(&index).is_empty(),
        "a degraded mark below the removed directory stays"
    );
    assert!(
        index.file_result(&beside.to_string_lossy()).is_some(),
        "a sibling that shares the directory's name was dropped"
    );
}

/// A directory read again loses its own mark, and only that one: each path
/// below it is read on its own, so its mark stays until it is.
#[test]
fn clearing_a_directory_mark_keeps_the_marks_below_it() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let nested = tmp.path().join("lib-a/src/nested");
    let unreadable = nested.join("b.rs");
    fs::create_dir_all(&nested).unwrap();
    fs::write(&unreadable, b"\xff\xfe\n").unwrap();
    let error = only_failure(index.reindex_files(std::slice::from_ref(&unreadable)));
    index.mark_file_degraded(&nested, &error);
    index.mark_file_degraded(&unreadable, &error);

    index.clear_degraded(&nested);

    assert_eq!(
        degraded(&index),
        vec![unreadable.to_string_lossy().into_owned()],
        "only the directory's own mark goes"
    );
}

// ---------------------------------------------------------------------------
// 4.T4: gate verdicts recomputed after change
// ---------------------------------------------------------------------------

#[test]
fn test_gate_verdicts_recomputed_after_change() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    // lib-a has build.rs using reqwest — gate rule should fire
    let verdicts = index.crate_verdicts("lib-a").expect("lib-a not indexed");
    let rules: Box<[&str]> = verdicts
        .iter()
        .map(|v| v.rule)
        .collect::<Vec<_>>()
        .into_boxed_slice();
    assert!(
        rules.contains(&"build-script-network"),
        "expected build-script-network verdict before change, found: {rules:?}"
    );

    // Replace build.rs to remove the network import
    let build_rs = tmp.path().join("lib-a/build.rs");
    fs::write(
        &build_rs,
        "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n",
    )
    .unwrap();

    assert_reindexed(&mut index, &build_rs);

    let verdicts = index.crate_verdicts("lib-a").expect("lib-a not indexed");
    let rules: Box<[&str]> = verdicts
        .iter()
        .map(|v| v.rule)
        .collect::<Vec<_>>()
        .into_boxed_slice();
    assert!(
        !rules.contains(&"build-script-network"),
        "expected build-script-network verdict gone after change, found: {rules:?}"
    );
}

#[test]
fn test_reindex_file_prefers_most_specific_crate_root() {
    let tmp = make_nested_workspace();
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let nested_extra = tmp.path().join("shared/nested/src/extra.rs");
    fs::write(
        &nested_extra,
        "use std::fs;\npub fn read_it() -> std::io::Result<String> { fs::read_to_string(\"x\") }\n",
    )
    .unwrap();

    assert_reindexed(&mut index, &nested_extra);

    let nested_caps = index.crate_profile("nested").unwrap().capabilities();
    let shared_caps = index.crate_profile("shared").unwrap().capabilities();

    assert!(nested_caps.contains(&Capability::FileRead));
    assert!(!shared_caps.contains(&Capability::FileRead));
}

// ---------------------------------------------------------------------------
// Step 4: Reindex preserves results through summary-based gate evaluation
// ---------------------------------------------------------------------------

#[test]
fn mcp_reindex_preserves_gate_verdicts_through_summary_evaluation() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    // lib-a has build.rs with reqwest — gate rule fires initially.
    let verdicts = index.crate_verdicts("lib-a").expect("lib-a not indexed");
    assert!(
        verdicts.iter().any(|v| v.rule == "build-script-network"),
        "expected build-script-network verdict before reindex"
    );

    // Reindex an unrelated file — gate verdicts must still be present.
    let lib_rs = tmp.path().join("lib-a/src/lib.rs");
    fs::write(&lib_rs, "use std::net::TcpStream;\npub fn net() {}\n").unwrap();
    assert_reindexed(&mut index, &lib_rs);

    let verdicts = index.crate_verdicts("lib-a").expect("lib-a not indexed");
    assert!(
        verdicts.iter().any(|v| v.rule == "build-script-network"),
        "build-script-network verdict must survive reindex of unrelated file"
    );

    // Reindex degraded file handling: mark a file degraded, verify it tracks.
    let bad_path = tmp.path().join("lib-a/src/not_utf8.rs");
    fs::write(&bad_path, b"\xff\xfe\n").unwrap();
    let err = only_failure(index.reindex_files(std::slice::from_ref(&bad_path)));
    index.mark_file_degraded(&bad_path, &err);

    let degraded: Box<[_]> = index
        .crate_degraded_files("lib-a")
        .unwrap()
        .collect::<Vec<_>>()
        .into_boxed_slice();
    assert!(
        !degraded.is_empty(),
        "degraded file should be tracked after failed reindex"
    );
}

// ---------------------------------------------------------------------------
// A module named `build.rs` is a source file on reindex, as it is at build
// ---------------------------------------------------------------------------

fn verdict_rules(index: &WorkspaceIndex, name: &str) -> Box<[&'static str]> {
    index
        .crate_verdicts(name)
        .expect("the crate is indexed")
        .iter()
        .map(|verdict| verdict.rule)
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

#[test]
fn reindex_of_module_named_build_rs_keeps_its_startup_analysis() {
    let tmp = make_module_named_build_workspace();
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let module = tmp.path().join("src/build.rs");
    let key = module.to_string_lossy().into_owned();
    let at_startup = index
        .file_result(&key)
        .expect("src/build.rs is indexed at startup")
        .capabilities
        .profile
        .clone();
    let rules_at_startup = verdict_rules(&index, "module-build");
    assert!(
        at_startup
            .findings
            .iter()
            .any(|finding| finding.capability == Capability::ProcessExec),
        "the module's process finding is indexed at startup: {at_startup:?}"
    );

    // The file is unchanged, so a reindex has nothing new to report.
    assert_reindexed(&mut index, &module);

    let after_reindex = &index
        .file_result(&key)
        .expect("src/build.rs is still indexed after reindex")
        .capabilities
        .profile;
    assert_eq!(
        after_reindex, &at_startup,
        "reindexing an unchanged module must reproduce its startup analysis"
    );
    assert_eq!(
        verdict_rules(&index, "module-build"),
        rules_at_startup,
        "reindexing an unchanged module must leave the crate's gate verdicts as they were"
    );
}

/// A file gone by the time it is read again leaves the index: it is gone, not
/// unreadable, so no degraded mark stays behind for a path that is not there.
#[test]
fn a_file_gone_before_it_is_read_again_leaves_the_index_unmarked() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let gone = tmp.path().join("lib-a/scripts/fetch_data.py");
    let key = gone.to_string_lossy().into_owned();
    assert!(
        index.file_result(&key).is_some(),
        "the fixture indexes the script"
    );
    fs::remove_file(&gone).unwrap();

    let failures = index.reindex_files(std::slice::from_ref(&gone));
    assert!(
        failures.is_empty() && index.file_result(&key).is_none() && !index.is_degraded(&gone),
        "a gone file is dropped without a mark: {failures:?}"
    );
}

/// A mark says the watcher could not read the file. A read that succeeds
/// makes that untrue, so it withdraws the mark.
#[test]
fn a_file_read_again_after_a_failed_read_loses_its_mark() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let file = tmp.path().join("lib-a/src/mended.rs");
    fs::write(&file, b"\xff\xfe\n").unwrap();
    let error = only_failure(index.reindex_files(std::slice::from_ref(&file)));
    index.mark_file_degraded(&file, &error);
    assert!(index.is_degraded(&file));

    fs::write(&file, "pub fn mended() {}\n").unwrap();
    assert_reindexed(&mut index, &file);

    assert!(
        !index.is_degraded(&file),
        "a file read again must lose the mark of its failed read"
    );
    assert!(index.file_result(&file.to_string_lossy()).is_some());
}
