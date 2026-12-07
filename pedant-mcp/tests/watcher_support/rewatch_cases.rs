//! What the watcher does when a change goes unreported, or is reported after
//! the path it names has changed again.
//!
//! On kqueue, a subdirectory created or removed in a watched directory makes
//! notify drop the watch on that directory and on everything below it, then
//! add them again after the drain. A change below the directory before the
//! watches are back is never reported. In one drain, notify reports the events
//! of one change in no fixed order, so the report of a directory can arrive
//! before the report that a subdirectory in it is gone.
//!
//! Each case changes the tree before the watcher has seen an earlier change:
//! as soon as a deletion from the fixture root is seen, while notify may still
//! be adding the root's watches again, or while the index is held, so that
//! nothing is applied until every change is done.

use std::fs;
use std::path::Path;
use std::thread;

use pedant_types::Capability;
use tempfile::TempDir;

use crate::guard::WatcherGuard;
use crate::live_workspace::{
    NETWORK_SCRIPT, NOT_UTF8, QUIET_SCRIPT, TOOLS, check, check_on, edit, holds, key_of, move_out,
    place_directory, place_file, prove_drain_finished, rename_in, stage_directory, stage_outside,
    wait_dropped, wait_indexed,
};
use crate::writable_fixture::copy_fixture_to_temp;
use crate::{ADDED_SOURCE, EDITED_SOURCE, WATCH_ESTABLISH};

/// A Rust source that a case adds to `src/` while the root is watched again.
const EXTRA_SOURCE: &str = "pub fn extra() {}\n";

/// A script that only the `tools` a case replaces holds.
const OLD_SCRIPT: &str = "tools/old.py";

/// How a case takes `tools` out of the root. A move out gives back the
/// staging directory, which the case holds until it ends.
type TakeAway = fn(&Path) -> Result<Option<TempDir>, Box<str>>;

/// Place `tools` and wait until the watcher follows it.
fn place_tools<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    place_directory(guard.root(), TOOLS)?;
    wait_indexed(guard, "tools", &key_of(guard.root(), "tools/gen.py"))?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))
}

/// Delete `directory` below `root`.
fn delete(root: &Path, directory: &str) -> Result<(), Box<str>> {
    fs::remove_dir_all(root.join(directory))
        .map_err(|source| Box::<str>::from(format!("failed to delete {directory}: {source}")))
}

/// Delete `tools`.
fn delete_tools(root: &Path) -> Result<Option<TempDir>, Box<str>> {
    delete(root, TOOLS.0).map(|()| None)
}

/// Move `tools` out of the tree.
fn move_tools_out(root: &Path) -> Result<Option<TempDir>, Box<str>> {
    move_out(root, TOOLS.0).map(Some)
}

/// Place a subdirectory in `tools` and wait for its script: only a followed
/// directory gets one indexed.
fn prove_tools_followed<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    let nested = stage_directory(guard.root(), ("nested", "more.py", QUIET_SCRIPT))?;
    rename_in(&guard.root().join(TOOLS.0), nested, "nested")?;
    wait_indexed(
        guard,
        "tools/nested/more.py",
        &key_of(guard.root(), "tools/nested/more.py"),
    )
}

/// Delete `tools`, then edit `src/lib.rs` and add `src/extra.rs` as soon as
/// the deletion is seen, while notify may still be adding the root's watches
/// again.
fn observe_changes_after_a_deletion<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    place_tools(guard)?;
    delete(guard.root(), TOOLS.0)?;
    wait_dropped(
        guard,
        "the deleted tools",
        &key_of(guard.root(), "tools/gen.py"),
    )?;

    edit(guard.root(), "src/lib.rs", ADDED_SOURCE)?;
    place_file(guard.root(), "src/extra.rs", EXTRA_SOURCE.as_bytes())?;
    let lib = key_of(guard.root(), "src/lib.rs");
    guard.wait_for("the edit to src/lib.rs is indexed", |index| {
        holds(index, &lib, Capability::Network)
    })?;
    wait_indexed(guard, "src/extra.rs", &key_of(guard.root(), "src/extra.rs"))
}

/// Give `tools` a second script, then take `tools` away and put a new `tools`
/// without that script in its place while the index is held, so the watcher
/// sees neither before both are done. Then prove the new one is followed.
fn observe_directory_replaced_unseen<W>(
    guard: &WatcherGuard<W>,
    take_away: TakeAway,
) -> Result<(), Box<str>> {
    place_tools(guard)?;
    place_file(guard.root(), OLD_SCRIPT, QUIET_SCRIPT.as_bytes())?;
    wait_indexed(guard, OLD_SCRIPT, &key_of(guard.root(), OLD_SCRIPT))?;
    let replacement = stage_directory(guard.root(), (TOOLS.0, TOOLS.1, NETWORK_SCRIPT))?;
    let held = guard.write(|_| {
        take_away(guard.root())
            .and_then(|held| rename_in(guard.root(), replacement, TOOLS.0).map(|()| held))
    })??;
    let followed = follow_replacement(guard);
    drop(held);
    followed
}

/// The new `tools` is followed: its script is read, the script only the old
/// one held is dropped, a subdirectory placed in it is indexed, and an edit to
/// its script arrives.
fn follow_replacement<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    let script = key_of(guard.root(), "tools/gen.py");
    guard.wait_for("the new script in tools is indexed", |index| {
        holds(index, &script, Capability::Network)
    })?;
    wait_dropped(
        guard,
        "the script only the old tools held",
        &key_of(guard.root(), OLD_SCRIPT),
    )?;
    prove_tools_followed(guard)?;
    edit(guard.root(), "tools/gen.py", QUIET_SCRIPT)?;
    guard.wait_for("the edit to tools/gen.py is indexed", |index| {
        index.file_result(&script).is_some() && !holds(index, &script, Capability::Network)
    })
}

/// Delete `tools` and create it again, unseen.
fn observe_deleted_and_replaced_unseen<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    observe_directory_replaced_unseen(guard, delete_tools)
}

/// Move `tools` out and create it again, unseen.
fn observe_moved_out_and_replaced_unseen<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    observe_directory_replaced_unseen(guard, move_tools_out)
}

/// Place `spare` and delete it, then delete `tools` as soon as that deletion is
/// seen, while notify may still be adding the root's watches again, so the
/// deletion of `tools` may never be reported. Then place `tools` again and
/// prove the new one is followed.
fn observe_deletion_while_watched_again<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    place_tools(guard)?;
    let script = key_of(guard.root(), "tools/gen.py");
    let spare = key_of(guard.root(), "spare/gen.py");
    place_directory(guard.root(), ("spare", TOOLS.1, TOOLS.2))?;
    wait_indexed(guard, "spare", &spare)?;
    prove_drain_finished(guard, (ADDED_SOURCE, Capability::Network))?;

    delete(guard.root(), "spare")?;
    wait_dropped(guard, "the deleted spare", &spare)?;
    delete(guard.root(), TOOLS.0)?;
    wait_dropped(guard, "the deleted tools", &script)?;

    place_directory(guard.root(), TOOLS)?;
    wait_indexed(guard, "the recreated tools", &script)?;
    prove_tools_followed(guard)
}

/// Place a script in the root that cannot be read, so the index holds only
/// its mark, then, while the index is held, place `spare` and fix the script.
/// On kqueue the placement makes notify watch the root again before the fix
/// is reported, so the fix arrives with the read of the root that follows.
fn observe_fix_while_watched_again<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let script = guard.root().join("gen.py");
    let key = key_of(guard.root(), "gen.py");
    place_file(guard.root(), "gen.py", NOT_UTF8)?;
    guard.wait_for("gen.py is degraded", |index| index.is_degraded(&script))?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;

    let spare = stage_directory(guard.root(), ("spare", TOOLS.1, TOOLS.2))?;
    guard.write(|_| {
        rename_in(guard.root(), spare, "spare")
            .and_then(|()| edit(guard.root(), "gen.py", NETWORK_SCRIPT))
    })??;
    guard.wait_for("the fixed gen.py is indexed", |index| {
        holds(index, &key, Capability::Network)
    })
}

/// In a workspace whose root no crate holds, delete the member `lib-c`, then
/// build a new `lib-c` outside the tree and move it in, with a source that
/// runs a process.
///
/// No crate owns the root, so only a watch on the root itself reports a member
/// that comes back.
fn observe_member_recreated<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let source = key_of(guard.root(), "lib-c/src/lib.rs");
    delete(guard.root(), "lib-c")?;
    wait_dropped(guard, "the deleted lib-c", &source)?;

    let staging = stage_outside(guard.root())?;
    let built = staging.path().join("lib-c");
    fs::create_dir_all(built.join("src"))
        .and_then(|()| {
            fs::write(
                built.join("Cargo.toml"),
                "[package]\nname = \"lib-c\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
        })
        .and_then(|()| fs::write(built.join("src/lib.rs"), EDITED_SOURCE))
        .and_then(|()| fs::rename(&built, guard.root().join("lib-c")))
        .map_err(|source| Box::<str>::from(format!("failed to place lib-c: {source}")))?;
    guard.wait_for("the recreated lib-c is indexed", |index| {
        holds(index, &source, Capability::ProcessExec)
    })
}

/// Place `tools` and take every permission from it, then, while the index is
/// held, place `spare` and edit `src/lib.rs`. On kqueue the placement makes
/// notify watch the root again before the edit is reported, so the edit
/// arrives with the read of the root that follows.
///
/// A user the mode binds is refused each read of `tools`: it stays marked
/// degraded through the read of the root, and its script keeps the last
/// result it had. A privileged user is not refused, and `tools` stays
/// unmarked. Either way the mode is restored before teardown.
#[cfg(unix)]
fn observe_refused_directory_read_again<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    use std::os::unix::fs::PermissionsExt;

    place_tools(guard)?;
    let tools = guard.root().join(TOOLS.0);
    let set_mode = |mode: u32| {
        fs::set_permissions(&tools, fs::Permissions::from_mode(mode)).map_err(|source| {
            Box::<str>::from(format!("failed to set the mode of tools: {source}"))
        })
    };
    set_mode(0o000)?;
    let refused = fs::read_dir(&tools)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
    let outcome = keep_through_a_read_of_the_root(guard, &tools, refused);
    let restored = set_mode(0o755);
    outcome.and(restored)
}

/// Read the root again with `tools` refused or not, and require its mark and
/// its script's result to be what the refusal makes them.
#[cfg(unix)]
fn keep_through_a_read_of_the_root<W>(
    guard: &WatcherGuard<W>,
    tools: &Path,
    refused: bool,
) -> Result<(), Box<str>> {
    let script = key_of(guard.root(), "tools/gen.py");
    guard.wait_for("tools is marked as this user's read of it went", |index| {
        index.is_degraded(tools) == refused
    })?;
    let spare = stage_directory(guard.root(), ("spare", TOOLS.1, TOOLS.2))?;
    guard.write(|_| {
        rename_in(guard.root(), spare, "spare")
            .and_then(|()| edit(guard.root(), "src/lib.rs", ADDED_SOURCE))
    })??;
    let lib = key_of(guard.root(), "src/lib.rs");
    guard.wait_for("the edit to src/lib.rs is indexed", |index| {
        holds(index, &lib, Capability::Network)
    })?;
    let (marked, held) = guard.read(|index| {
        (
            index.is_degraded(tools),
            index.file_result(&script).is_some(),
        )
    })?;
    match (marked == refused, held) {
        (true, true) => Ok(()),
        _ => Err(Box::from(format!(
            "after the root was read again, tools marked: {marked}, its script held: {held}; \
             this user was refused: {refused}"
        ))),
    }
}

/// A change made while notify adds the watches below a directory again is
/// still indexed.
#[test]
fn watcher_indexes_changes_made_while_a_directory_is_watched_again() {
    check(
        observe_changes_after_a_deletion,
        "a change made while the root is watched again must be indexed",
    );
}

/// A directory deleted and created again before the watcher reads either is
/// followed as the new directory it is.
#[test]
fn watcher_follows_a_directory_deleted_and_replaced_before_it_saw_either() {
    check(
        observe_deleted_and_replaced_unseen,
        "a directory deleted and replaced unseen must be followed",
    );
}

/// A directory moved out and created again before the watcher reads either
/// is followed as the new directory it is.
#[test]
fn watcher_follows_a_directory_moved_out_and_replaced_before_it_saw_either() {
    check(
        observe_moved_out_and_replaced_unseen,
        "a directory moved out and replaced unseen must be followed",
    );
}

/// A directory whose deletion was never reported is forgotten, so the one
/// created in its place is followed.
#[test]
fn watcher_follows_a_directory_recreated_after_an_unreported_deletion() {
    check(
        observe_deletion_while_watched_again,
        "a directory deleted unreported and created again must be followed",
    );
}

/// A file the index could only mark degraded, fixed while notify adds the
/// watches below its directory again, is indexed.
#[test]
fn watcher_indexes_a_degraded_file_fixed_while_its_directory_is_watched_again() {
    check(
        observe_fix_while_watched_again,
        "a degraded file fixed while the root is watched again must be indexed",
    );
}

/// A member of a workspace whose root no crate holds, deleted and created
/// again, is followed again.
#[test]
fn watcher_follows_a_member_created_again_in_a_root_no_crate_holds() {
    check_on(
        copy_fixture_to_temp("multi_crate"),
        observe_member_recreated,
        "a member created again in a virtual workspace must be indexed",
    );
}

/// Reading the tree again leaves a refused directory marked and the last
/// results below it in place: the read could not see what it holds.
#[cfg(unix)]
#[test]
fn watcher_keeps_a_refused_directory_marked_when_it_reads_the_tree_again() {
    check(
        observe_refused_directory_read_again,
        "a refused directory must stay marked, with its last results, through a read of the tree",
    );
}
