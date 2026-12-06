//! What the watcher does when an editor saves `build.rs` atomically.
//!
//! Most editors save by writing a temporary file and renaming it over the
//! original. The rename replaces the file's inode, so a watch held on the old
//! inode ends. The watcher has to keep the build script indexed through such a
//! save and keep seeing later saves.

use std::sync::{Arc, RwLock};
use std::thread;

use pedant_mcp::index::WorkspaceIndex;
use pedant_mcp::watcher::start_watcher;
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::writable_fixture::copy_fixture_to_temp;
use crate::{WATCH_ESTABLISH, place_source};

/// The first saved build script: it reads a file.
const FIRST_SAVE: &str = "fn main() { let _ = std::fs::read_to_string(\"x\"); }\n";

/// The second saved build script: it runs a process.
const SECOND_SAVE: &str =
    "use std::process::Command;\nfn main() { let _ = Command::new(\"ls\").status(); }\n";

/// Whether the indexed result for `key` holds a finding of `capability`.
fn indexed_with(index: &WorkspaceIndex, key: &str, capability: Capability) -> bool {
    index.file_result(key).is_some_and(|result| {
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|finding| finding.capability == capability)
    })
}

/// Wait for `capability` in the build script's entry, and on a timeout say
/// whether the entry is there at all.
fn wait_for_save<W>(
    guard: &WatcherGuard<W>,
    key: &str,
    capability: Capability,
    description: &str,
) -> Result<(), Box<str>> {
    guard
        .wait_for(description, |index| indexed_with(index, key, capability))
        .map_err(|timeout| {
            let present = guard.read(|index| index.file_result(key).is_some());
            Box::from(format!("{timeout}; build.rs indexed: {present:?}"))
        })
}

/// Save `lib-a/build.rs` twice by rename and require each save in the index.
fn observe_atomic_build_script_saves<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);

    let build_rs = guard.root().join("lib-a/build.rs");
    let staging = guard.root().join("lib-a/build.staged");
    let key = build_rs.to_string_lossy().into_owned();

    place_source(&staging, &build_rs, FIRST_SAVE)?;
    wait_for_save(
        guard,
        &key,
        Capability::FileRead,
        "the first atomic save of build.rs is indexed",
    )?;

    place_source(&staging, &build_rs, SECOND_SAVE)?;
    wait_for_save(
        guard,
        &key,
        Capability::ProcessExec,
        "the second atomic save of build.rs is indexed",
    )
}

#[test]
fn watcher_keeps_build_script_indexed_through_atomic_saves() {
    let workspace = copy_fixture_to_temp("multi_crate");
    let root = workspace.path().canonicalize().unwrap();
    let index = Arc::new(RwLock::new(WorkspaceIndex::build(&root, None).unwrap()));
    let watcher = start_watcher(&index).unwrap();
    let guard = WatcherGuard::adopt(workspace, root, index, watcher);

    let outcome = observe_atomic_build_script_saves(&guard);
    let teardown = guard.shut_down();

    outcome.expect("each atomic save of build.rs must reach the index");
    teardown.expect("the watcher must release the index before the workspace drops");
}
