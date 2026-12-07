//! What the watcher does with a directory created after it started, and how
//! many watches one file gets.
//!
//! A directory the plan watches one level at a time, such as a workspace root
//! that is also a package, does not cover a subdirectory created later. The
//! watcher plans each new directory as it appears, registers its watches, and
//! indexes what it holds, so files in it are followed like any other.
//!
//! The fixture root holds `Cargo.toml`, which no watch covers because the index
//! does not hold it. kqueue reports a change to a directory by naming the
//! first entry it holds no watch for, so on macOS the report can name the
//! manifest instead of what arrived. Every case here places its arrival beside
//! that manifest.

use std::collections::BTreeMap;
use std::fs;
use std::thread;

use notify::WatcherKind;
use pedant_mcp::index::{WatchTarget, WorkspaceIndex};
use pedant_mcp::watcher::registrations;
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::live_workspace::{
    NETWORK_SCRIPT, QUIET_SCRIPT, TOOLS, check, edit_and_wait, key_of, move_out, place_directory,
    place_file, prove_drain_finished, wait_dropped, wait_indexed,
};
use crate::{ADDED_SOURCE, EDITED_SOURCE, WATCH_ESTABLISH, project_fixture};

/// Bytes no reader accepts as text, so the index marks the file degraded.
const NOT_UTF8: &[u8] = b"\xff\xfe\n";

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
        directory: TOOLS.0,
        file: TOOLS.1,
        first: TOOLS.2,
        edited: NETWORK_SCRIPT,
        edited_capability: Capability::Network,
        drain_probe: (ADDED_SOURCE, Capability::Network),
    },
];

/// Place each row's directory, wait for its file, then edit the file.
fn observe_new_directories<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    for row in ROWS {
        place_directory(guard.root(), (row.directory, row.file, row.first))?;
        let relative = format!("{}/{}", row.directory, row.file);
        wait_indexed(guard, row.directory, &key_of(guard.root(), &relative))?;
        prove_drain_finished(guard, row.drain_probe)?;
        edit_and_wait(guard, &relative, (row.edited, row.edited_capability))?;
    }
    Ok(())
}

/// Place a script directly in the root, beside the manifest, wait for it, then
/// edit it.
fn observe_new_root_file<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    place_file(guard.root(), "gen.py", QUIET_SCRIPT.as_bytes())?;
    wait_indexed(guard, "gen.py", &key_of(guard.root(), "gen.py"))?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;
    edit_and_wait(guard, "gen.py", (NETWORK_SCRIPT, Capability::Network))
}

/// Place a script in the root that cannot be read, wait for it to be marked
/// degraded, then fix it.
fn observe_unreadable_root_file<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let key = key_of(guard.root(), "gen.py");
    place_file(guard.root(), "gen.py", NOT_UTF8)?;
    guard.wait_for("gen.py is degraded", |index| {
        index
            .crate_degraded_files("root-app")
            .is_some_and(|mut files| files.any(|(path, _)| path == key))
    })?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;
    edit_and_wait(guard, "gen.py", (NETWORK_SCRIPT, Capability::Network))
}

/// Place `tools`, delete it, place it again, then edit its script.
fn observe_recreated_directory<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let relative = format!("{}/{}", TOOLS.0, TOOLS.1);
    let key = key_of(guard.root(), &relative);
    place_directory(guard.root(), TOOLS)?;
    wait_indexed(guard, "tools", &key)?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;

    fs::remove_dir_all(guard.root().join(TOOLS.0))
        .map_err(|source| Box::<str>::from(format!("failed to delete tools: {source}")))?;
    wait_dropped(guard, "the deleted tools", &key)?;

    place_directory(guard.root(), TOOLS)?;
    wait_indexed(guard, "the recreated tools", &key)?;
    prove_drain_finished(guard, (ADDED_SOURCE, Capability::Network))?;
    edit_and_wait(guard, &relative, (NETWORK_SCRIPT, Capability::Network))
}

/// Place `tools`, then move it out of the tree.
fn observe_moved_out_directory<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let key = key_of(guard.root(), &format!("{}/{}", TOOLS.0, TOOLS.1));
    place_directory(guard.root(), TOOLS)?;
    wait_indexed(guard, "tools", &key)?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;

    let moved = move_out(guard.root(), TOOLS.0)?;
    let dropped = wait_dropped(guard, "the script of the moved-out tools", &key);
    drop(moved);
    dropped
}

#[test]
fn watcher_follows_files_in_directories_created_after_it_started() {
    check(
        observe_new_directories,
        "a file in a new directory must be indexed and followed",
    );
}

#[test]
fn watcher_follows_a_new_file_beside_entries_it_does_not_watch() {
    check(
        observe_new_root_file,
        "a new file beside an unwatched manifest must be indexed and followed",
    );
}

/// A new file that could not be read is still followed: the edit that fixes it
/// has to reach the index.
#[test]
fn watcher_follows_a_new_file_that_could_not_be_read_until_it_is_fixed() {
    check(
        observe_unreadable_root_file,
        "a new file that could not be read must be followed until it is fixed",
    );
}

/// The watches the deleted directory held went with it, so the directory
/// created in its place is new.
#[test]
fn watcher_follows_a_directory_created_again_after_it_was_deleted() {
    check(
        observe_recreated_directory,
        "a directory created again must be followed again",
    );
}

/// A move out of the tree reports the directory, never the files inside it.
#[test]
fn watcher_drops_the_files_of_a_directory_moved_out_of_the_tree() {
    check(
        observe_moved_out_directory,
        "the files of a directory moved out must leave the index",
    );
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
