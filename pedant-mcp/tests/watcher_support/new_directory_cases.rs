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
use std::time::Duration;

use notify::WatcherKind;
use pedant_mcp::index::{PlanScope, WatchTarget, WorkspaceIndex};
use pedant_mcp::watcher::registrations;
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::live_workspace::{
    NETWORK_SCRIPT, NOT_UTF8, QUIET_SCRIPT, TOOLS, check, edit_and_wait, key_of, move_out,
    place_directory, place_file, prove_drain_finished, stage_outside, wait_dropped, wait_indexed,
};
use crate::{ADDED_SOURCE, EDITED_SOURCE, WATCH_ESTABLISH, project_fixture};

/// How long after a new directory is placed a case places a file in it: long
/// enough for the watcher to read the directory, and shorter than a backend
/// can take to hold the directory's watch.
const AFTER_THE_READ: Duration = Duration::from_millis(50);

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

/// Place a script directly in the root, beside the manifest, and edit it as
/// soon as the index holds it.
///
/// On kqueue the report names the manifest, so the script's watch is the one
/// the watcher registers, and the edit is reported only if that watch is held
/// before the index shows the script.
fn observe_new_root_file<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    place_file(guard.root(), "gen.py", QUIET_SCRIPT.as_bytes())?;
    wait_indexed(guard, "gen.py", &key_of(guard.root(), "gen.py"))?;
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

/// Place `tools`, then, once the watcher has read it and before its watch can
/// be held, place another script in it.
///
/// No backend reports a file created in a directory it does not watch yet, so
/// the script reaches the index only if the watcher reads `tools` again once
/// the watch is held.
fn observe_file_created_while_watched<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    place_directory(guard.root(), TOOLS)?;
    thread::sleep(AFTER_THE_READ);
    let staging = stage_outside(guard.root())?;
    let staged = staging.path().join("late.py");
    fs::write(&staged, NETWORK_SCRIPT)
        .and_then(|()| fs::rename(&staged, guard.root().join("tools/late.py")))
        .map_err(|source| Box::<str>::from(format!("failed to place tools/late.py: {source}")))?;
    wait_indexed(
        guard,
        "tools/late.py",
        &key_of(guard.root(), "tools/late.py"),
    )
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

/// The watch comes before the read: an edit made the moment the index holds a
/// new file is reported.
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

/// A file created in a new directory before the watcher holds its watch is
/// still indexed.
#[test]
fn watcher_indexes_a_file_created_in_a_new_directory_before_its_watch_is_held() {
    check(
        observe_file_created_while_watched,
        "a file created before a new directory's watch is held must be indexed",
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
    let plan = index.watch_plan(PlanScope::Workspace);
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

/// Files found after the watch began are planned a watch each, but only the
/// ones a crate gives a role: a change to any other file matters to no result.
#[test]
fn new_files_are_planned_a_watch_only_where_a_crate_gives_them_a_role() {
    let workspace = project_fixture::build_project_workspace();
    let root = workspace.path();
    let script = root.join("gen.py");
    let notes = root.join("notes.txt");
    let built = root.join("target/gen.py");
    let index = WorkspaceIndex::build(root, None).unwrap();

    let found = [script.clone(), notes, built];
    let plan = index.watch_plan(PlanScope::NewFiles(&found));
    assert_eq!(
        (plan.targets, plan.files),
        (vec![WatchTarget::File(script.clone())], vec![script]),
        "only the script has a role: notes have no language, and target/ is no crate's"
    );
}

/// A workspace root no crate holds is watched one level at a time, so a
/// member that comes back is reported; its members are watched as before.
#[test]
fn a_workspace_root_no_crate_holds_is_watched_one_level_at_a_time() {
    let workspace = crate::writable_fixture::copy_fixture_to_temp("multi_crate");
    let root = workspace.path().to_path_buf();
    let index = WorkspaceIndex::build(&root, None).unwrap();

    let plan = index.watch_plan(PlanScope::Workspace);
    let root_watches: Vec<&WatchTarget> = plan
        .targets
        .iter()
        .filter(|target| matches!(target, WatchTarget::Tree(path) | WatchTarget::Directory(path) if *path == root))
        .collect();
    assert_eq!(
        root_watches,
        vec![&WatchTarget::Directory(root.clone())],
        "the root is watched once, one level at a time: {:?}",
        plan.targets
    );
    assert!(
        plan.targets
            .contains(&WatchTarget::Tree(root.join("lib-c"))),
        "and each member as before: {:?}",
        plan.targets
    );
    let outside: Vec<&WatchTarget> = plan
        .targets
        .iter()
        .filter(|target| {
            let (WatchTarget::Tree(path) | WatchTarget::Directory(path) | WatchTarget::File(path)) =
                target;
            !path.starts_with(&root)
        })
        .collect();
    assert!(
        outside.is_empty(),
        "nothing above the workspace root is watched: {outside:?}"
    );
}
