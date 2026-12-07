//! When the watcher marks a directory degraded, and when it takes the mark
//! back.
//!
//! A mark tells `audit_crate` that what a path holds may be missing. So a
//! followed directory the watcher cannot read is marked, the read that next
//! succeeds withdraws the mark, and a directory that is gone is never marked:
//! a change inside it can be announced after it went.

use std::fs;
use std::io;
use std::path::Path;
use std::thread;

use pedant_mcp::index::IndexError;
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::live_workspace::{
    QUIET_SCRIPT, TOOLS, check, key_of, place_directory, place_file, prove_drain_finished,
    rename_in, stage_directory, wait_dropped, wait_indexed,
};
use crate::{EDITED_SOURCE, WATCH_ESTABLISH};

/// Place `tools`, then take every permission from it. The change of mode is
/// reported on `tools`, so the watcher reads it again.
///
/// A user the mode binds is refused that read, and the watcher has to mark
/// `tools` degraded. A privileged user is not refused, and the watcher has to
/// leave it unmarked: a directory placed afterwards is indexed only once the
/// read of `tools` is done. Either way the mode is restored before teardown.
#[cfg(unix)]
fn observe_followed_directory_refused<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    use std::os::unix::fs::PermissionsExt;

    thread::sleep(WATCH_ESTABLISH);
    let tools = guard.root().join(TOOLS.0);
    place_directory(guard.root(), TOOLS)?;
    wait_indexed(
        guard,
        "tools",
        &key_of(guard.root(), &format!("{}/{}", TOOLS.0, TOOLS.1)),
    )?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;

    let set_mode = |mode: u32| {
        fs::set_permissions(&tools, fs::Permissions::from_mode(mode)).map_err(|source| {
            Box::<str>::from(format!("failed to set the mode of tools: {source}"))
        })
    };
    set_mode(0o000)?;
    let refused =
        fs::read_dir(&tools).is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
    let outcome = match refused {
        true => guard.wait_for("the refused tools is degraded", |index| {
            index.is_degraded(&tools)
        }),
        false => readable_and_unmarked(guard, &tools),
    };
    let restored = set_mode(0o755);
    outcome.and(restored)
}

/// For a user the mode does not bind: place another directory, which is
/// indexed only once the read of `tools` is done, then require `tools` to be
/// unmarked.
#[cfg(unix)]
fn readable_and_unmarked<W>(guard: &WatcherGuard<W>, tools: &Path) -> Result<(), Box<str>> {
    place_directory(guard.root(), ("last", TOOLS.1, TOOLS.2))?;
    wait_indexed(
        guard,
        "last",
        &key_of(guard.root(), &format!("last/{}", TOOLS.1)),
    )?;
    match guard.read(|index| index.is_degraded(tools))? {
        true => Err(Box::from(
            "tools is degraded though this user could read it",
        )),
        false => Ok(()),
    }
}

/// Mark the root degraded, as a refused read of it does, then place a file in
/// it. The read of the root that follows succeeds, so the mark has to go.
fn observe_root_read_again<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let root = guard.root().to_path_buf();
    let refused = IndexError::Io {
        path: root.to_string_lossy().into(),
        source: io::Error::from(io::ErrorKind::PermissionDenied),
    };
    guard.write(|index| index.mark_file_degraded(&root, &refused))?;
    place_file(guard.root(), "gen.py", QUIET_SCRIPT.as_bytes())?;
    wait_indexed(guard, "gen.py", &key_of(guard.root(), "gen.py"))?;
    guard.wait_for("the read root is no longer degraded", |index| {
        !index.is_degraded(&root)
    })
}

/// Place `tools`, then move `later` in and delete `tools` while the index is
/// held, so each notification they raise is queued before any is applied.
///
/// The deletion of `tools/gen.py` announces a change in `tools` before the
/// removal of `tools` itself is reported, and that report clears every mark
/// below `tools`. The order makes the announcement wait past that report: the
/// thread that follows directories takes its messages in order, it first
/// adopts `later`, and registering a watch waits on the backend's thread,
/// which on inotify applies every queued notification first. So the change in
/// `tools` is read after `tools` is gone and after its removal was applied.
///
/// Once a directory placed afterwards is indexed, every message the deletion
/// raised has been handled: only that thread indexes a new directory.
fn observe_deleted_directory<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    let tools = guard.root().join(TOOLS.0);
    let key = key_of(guard.root(), &format!("{}/{}", TOOLS.0, TOOLS.1));
    place_directory(guard.root(), TOOLS)?;
    wait_indexed(guard, "tools", &key)?;
    prove_drain_finished(guard, (EDITED_SOURCE, Capability::ProcessExec))?;

    let later = stage_directory(guard.root(), ("later", TOOLS.1, TOOLS.2))?;
    guard.write(|_| {
        rename_in(guard.root(), later, "later").and_then(|()| {
            fs::remove_dir_all(&tools)
                .map_err(|source| Box::<str>::from(format!("failed to delete tools: {source}")))
        })
    })??;
    wait_dropped(guard, "the deleted tools", &key)?;
    place_directory(guard.root(), ("last", TOOLS.1, TOOLS.2))?;
    wait_indexed(
        guard,
        "last",
        &key_of(guard.root(), &format!("last/{}", TOOLS.1)),
    )?;

    let phantoms = guard.read(|index| {
        index
            .crate_degraded_files("root-app")
            .map(|files| {
                files
                    .filter(|(path, _)| Path::new(path).starts_with(&tools))
                    .map(|(path, error)| format!("{path}: {error}"))
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default()
    })?;
    match phantoms.is_empty() {
        true => Ok(()),
        false => Err(Box::from(format!(
            "a deleted directory is marked degraded: {phantoms:?}"
        ))),
    }
}

/// A followed directory the watcher cannot read is marked degraded, so
/// `audit_crate` reports that what it holds may be missing.
#[cfg(unix)]
#[test]
fn watcher_marks_a_followed_directory_it_cannot_read() {
    check(
        observe_followed_directory_refused,
        "a followed directory the watcher cannot read must be marked degraded",
    );
}

/// A mark says what the watcher could not read. Once it reads the directory,
/// the mark is no longer true.
#[test]
fn watcher_clears_the_mark_of_a_directory_it_reads_again() {
    check(
        observe_root_read_again,
        "a directory read again must lose its degraded mark",
    );
}

/// A directory deleted with its files is gone, not unreadable: the changes the
/// deletion reports in it can arrive after it is gone.
#[test]
fn watcher_marks_nothing_degraded_for_a_directory_deleted_with_its_files() {
    check(
        observe_deleted_directory,
        "a deleted directory must leave no degraded mark",
    );
}
