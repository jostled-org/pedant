//! What the watcher does with a directory created after it started, and how
//! many watches one file gets.
//!
//! A directory the plan watches one level at a time, such as a workspace root
//! that is also a package, does not cover a subdirectory created later. The
//! watcher plans each new directory as it appears, registers its watches, and
//! indexes what it holds, so files in it are followed like any other.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::thread;

use notify::WatcherKind;
use pedant_mcp::index::{WatchTarget, WorkspaceIndex};
use pedant_mcp::watcher::{registrations, start_watcher};
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::{ADDED_SOURCE, EDITED_SOURCE, WATCH_ESTABLISH, project_fixture};

/// A new directory, the file it arrives with, and that file's first and
/// edited contents with a capability only the edit carries.
struct NewDirectoryRow {
    directory: &'static str,
    file: &'static str,
    first: &'static str,
    edited: &'static str,
    edited_capability: Capability,
    /// What `src/lib.rs` is rewritten to, with a capability it did not hold
    /// before, to prove the backend's drain is over.
    drain_probe: (&'static str, Capability),
}

const ROWS: [NewDirectoryRow; 2] = [
    // Under `src/`, which the plan watches as a whole tree.
    NewDirectoryRow {
        directory: "src/newmod",
        file: "mod.rs",
        first: "pub fn quiet() {}\n",
        edited: EDITED_SOURCE,
        edited_capability: Capability::ProcessExec,
        drain_probe: (EDITED_SOURCE, Capability::ProcessExec),
    },
    // Directly under the root package's directory, which holds member
    // packages and so is watched one level at a time.
    NewDirectoryRow {
        directory: "tools",
        file: "gen.py",
        first: "print('quiet')\n",
        edited: "import socket\nsocket.create_connection((\"127.0.0.1\", 0))\n",
        edited_capability: Capability::Network,
        drain_probe: (ADDED_SOURCE, Capability::Network),
    },
];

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

/// Build `row`'s directory outside the watched tree and rename it in, so the
/// one event the watcher sees already carries the file.
fn place_directory(guard_root: &Path, row: &NewDirectoryRow) -> Result<(), Box<str>> {
    let outside = guard_root
        .parent()
        .ok_or_else(|| Box::<str>::from("the workspace root has a parent"))?;
    let staging = tempfile::tempdir_in(outside)
        .map_err(|source| Box::<str>::from(format!("failed to stage: {source}")))?;
    let staged = staging.path().join("staged");
    fs::create_dir(&staged)
        .and_then(|()| fs::write(staged.join(row.file), row.first))
        .and_then(|()| fs::rename(&staged, guard_root.join(row.directory)))
        .map_err(|source| Box::<str>::from(format!("failed to place {}: {source}", row.directory)))
}

/// Edit a source the watcher has held since it started, and wait for it.
///
/// On kqueue the backend registers a new directory's watch after the drain
/// that reported it; seeing a later edit proves that drain is over.
fn prove_drain_finished<W>(
    guard: &WatcherGuard<W>,
    (content, capability): (&str, Capability),
) -> Result<(), Box<str>> {
    let lib = guard.root().join("src/lib.rs");
    let key = lib.to_string_lossy().into_owned();
    fs::write(&lib, content)
        .map_err(|source| Box::<str>::from(format!("failed to edit {key}: {source}")))?;
    guard.wait_for("the edit to src/lib.rs is indexed", |index| {
        holds(index, &key, capability)
    })
}

/// Place each row's directory, wait for its file, then edit the file.
fn observe_new_directories<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    for row in ROWS {
        place_directory(guard.root(), &row)?;
        let file = guard.root().join(row.directory).join(row.file);
        let key = file.to_string_lossy().into_owned();
        guard.wait_for(&format!("{} is indexed", row.directory), |index| {
            index.file_result(&key).is_some()
        })?;

        prove_drain_finished(guard, row.drain_probe)?;
        fs::write(&file, row.edited)
            .map_err(|source| Box::<str>::from(format!("failed to edit {key}: {source}")))?;
        guard.wait_for(
            &format!("the edit in {} is indexed", row.directory),
            |index| holds(index, &key, row.edited_capability),
        )?;
    }
    Ok(())
}

#[test]
fn watcher_follows_files_in_directories_created_after_it_started() {
    let workspace = project_fixture::build_project_workspace();
    let root = workspace.path().canonicalize().unwrap();
    let index = Arc::new(RwLock::new(WorkspaceIndex::build(&root, None).unwrap()));
    let watcher = start_watcher(&index).unwrap();
    let guard = WatcherGuard::adopt(workspace, root, index, watcher);

    let outcome = observe_new_directories(&guard);
    let teardown = guard.shut_down();

    outcome.expect("a file in a new directory must be indexed and followed");
    teardown.expect("the watcher must release the index before the workspace drops");
}

#[test]
fn only_kqueue_gets_a_second_watch_on_a_file_its_directory_covers() {
    let workspace = project_fixture::build_project_workspace();
    fs::write(workspace.path().join("package.json"), "{}\n").unwrap();
    let index = WorkspaceIndex::build(workspace.path(), None).unwrap();
    let plan = index.watch_plan(None);
    let manifest = WatchTarget::File(workspace.path().join("package.json"));
    assert!(
        plan.targets.contains(&manifest),
        "the root manifest sits in a directory watched one level at a time: {:?}",
        plan.targets
    );

    for (backend, file_watches) in [
        (WatcherKind::Kqueue, true),
        (WatcherKind::Inotify, false),
        (WatcherKind::ReadDirectoryChangesWatcher, false),
    ] {
        let registered: Box<[&WatchTarget]> = registrations(&plan.targets, backend).collect();
        assert_eq!(
            registered.contains(&&manifest),
            file_watches,
            "{backend:?}: a file watch beside its directory's watch"
        );

        // Every other path is registered once, whatever the backend.
        let mut seen = BTreeMap::new();
        for target in registered.iter() {
            let path = match target {
                WatchTarget::Tree(path)
                | WatchTarget::Directory(path)
                | WatchTarget::File(path) => path,
            };
            *seen.entry(path).or_insert(0_u8) += 1;
        }
        assert!(
            seen.values().all(|count| *count == 1),
            "{backend:?}: no path is registered twice: {seen:?}"
        );
    }
}
