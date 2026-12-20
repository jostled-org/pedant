//! What the watcher does when a non-Rust source or manifest changes.
//!
//! Startup indexes a crate's scripts and manifests beside its Rust sources, so
//! the watcher has to keep them current too: an edit, a new file, and a removal
//! each have to reach the index while the server runs.

use std::fs;
use std::sync::{Arc, RwLock};
use std::thread;

use pedant_mcp::index::WorkspaceIndex;
use pedant_mcp::watcher::start_watcher;
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::writable_fixture::copy_fixture_to_temp;
use crate::{WATCH_ESTABLISH, place_source};

/// The edited script: it runs a process instead of fetching a URL.
const EDITED_SCRIPT: &str = "import subprocess\nsubprocess.run([\"ls\"])\n";

/// The edited manifest: its install hook moves from `postinstall` to
/// `preinstall`.
const EDITED_MANIFEST: &str = "{\n  \"name\": \"lib-a-hooks\",\n  \"scripts\": {\n    \"preinstall\": \"node fetch.js\"\n  }\n}\n";

/// The added script: it opens a socket.
const ADDED_SCRIPT: &str = "import socket\nsocket.create_connection((\"127.0.0.1\", 0))\n";

/// The same from a shell script that has no extension.
const ADDED_SHELL_SCRIPT: &str = "#!/bin/sh\ncurl -s https://example.com\n";

/// Whether the indexed result for `key` holds a finding of `capability`.
fn holds(index: &WorkspaceIndex, key: &str, capability: Capability) -> bool {
    index.file_result(key).is_some_and(|result| {
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|finding| finding.capability == capability)
    })
}

/// Whether the indexed result for `key` holds evidence that mentions `text`.
fn holds_evidence(index: &WorkspaceIndex, key: &str, text: &str) -> bool {
    index.file_result(key).is_some_and(|result| {
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|finding| finding.evidence.contains(text))
    })
}

/// Edit a script and a manifest the watcher has held since it started.
///
/// Each new text carries a finding the old text lacks, so the truncated state
/// an in-place write passes through can never satisfy the wait.
fn observe_edits<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);

    let script = guard.root().join("lib-a/scripts/fetch_data.py");
    let script_key = script.to_string_lossy().into_owned();
    fs::write(&script, EDITED_SCRIPT)
        .map_err(|source| Box::<str>::from(format!("failed to edit {script_key}: {source}")))?;
    guard.wait_for("the edited script is reindexed", |index| {
        holds(index, &script_key, Capability::ProcessExec)
    })?;

    let manifest = guard.root().join("lib-a/package.json");
    let manifest_key = manifest.to_string_lossy().into_owned();
    fs::write(&manifest, EDITED_MANIFEST)
        .map_err(|source| Box::<str>::from(format!("failed to edit {manifest_key}: {source}")))?;
    guard.wait_for("the edited manifest is reindexed", |index| {
        holds_evidence(index, &manifest_key, "preinstall")
    })
}

/// Add a script by rename and remove it again.
fn observe_added_and_removed_script<W>(
    guard: &WatcherGuard<W>,
    name: &str,
    source: &str,
) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);

    let script = guard.root().join("lib-a/scripts").join(name);
    let key = script.to_string_lossy().into_owned();
    place_source(&guard.root().join("added.staged"), &script, source)?;
    guard.wait_for("the added script is indexed", |index| {
        holds(index, &key, Capability::Network)
    })?;

    fs::remove_file(&script)
        .map_err(|source| Box::<str>::from(format!("failed to remove {key}: {source}")))?;
    guard.wait_for("the removed script is dropped from the index", |index| {
        index.file_result(&key).is_none()
    })
}

#[test]
fn watcher_reindexes_edited_script_and_manifest() {
    let workspace = copy_fixture_to_temp("multi_crate");
    let root = workspace.path().canonicalize().unwrap();
    let index = Arc::new(RwLock::new(WorkspaceIndex::build(&root, None).unwrap()));
    let watcher = start_watcher(&index).unwrap();
    let guard = WatcherGuard::adopt(workspace, root, index, watcher);

    let outcome = observe_edits(&guard);
    let teardown = guard.shut_down();

    outcome.expect("an edit to a script or a manifest must reach the index");
    teardown.expect("the watcher must release the index before the workspace drops");
}

#[test]
fn watcher_indexes_added_script_and_drops_removed_one() {
    let workspace = copy_fixture_to_temp("multi_crate");
    let root = workspace.path().canonicalize().unwrap();
    let index = Arc::new(RwLock::new(WorkspaceIndex::build(&root, None).unwrap()));
    let watcher = start_watcher(&index).unwrap();
    let guard = WatcherGuard::adopt(workspace, root, index, watcher);

    // The second has no extension, so only its first line names its language.
    let outcome = observe_added_and_removed_script(&guard, "added.py", ADDED_SCRIPT)
        .and_then(|()| observe_added_and_removed_script(&guard, "added", ADDED_SHELL_SCRIPT));
    let teardown = guard.shut_down();

    outcome.expect("an added script must be indexed and a removed one dropped");
    teardown.expect("the watcher must release the index before the workspace drops");
}
