//! What the callback does with one notification.

use std::io::Write;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::RwLock;

use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind};

use super::{BackendSentinel, WatcherError};
use crate::index::{WorkspaceIndex, write_index};

/// What [`contain_panic`] reports for a panic whose payload is not text.
const NON_TEXT_PAYLOAD: &str = "a panic with a non-text payload";

/// Run `work`, and turn a panic inside it into an error instead of an unwind.
///
/// The notify backends run the callback on a thread they do not guard: on
/// Linux and macOS a panic ends that thread, so no later change is seen and
/// dropping the watcher then panics too, and on Windows the callback runs
/// inside a system routine a panic cannot unwind through, so the process
/// aborts.
pub fn contain_panic(work: impl FnOnce()) -> Result<(), WatcherError> {
    panic::catch_unwind(AssertUnwindSafe(work)).map_err(|payload| {
        let message = match (
            payload.downcast_ref::<&str>(),
            payload.downcast_ref::<String>(),
        ) {
            (Some(text), _) => Box::from(*text),
            (None, Some(text)) => Box::from(text.as_str()),
            (None, None) => Box::from(NON_TEXT_PAYLOAD),
        };
        WatcherError::Panicked { message }
    })
}

/// Apply one notification, or report the backend's error.
pub(super) fn handle_notification(
    notification: Result<Event, notify::Error>,
    index: &RwLock<WorkspaceIndex>,
    sentinel: &BackendSentinel,
) {
    match notification {
        Ok(event) => handle_fs_event(&event, index, sentinel),
        Err(error) => report_watcher_error(&WatcherError::Notify(error)),
    }
}

/// Bring the index in line with the disk for every path an event names, and
/// tell the thread that follows directories what changed.
///
/// The event kind says only that something happened. What the index must hold
/// is what the disk holds now: a rename over a file is reported as the old
/// file's removal on some backends and as a create on others. So each file
/// path is reconciled with the disk rather than replayed, and a path that is
/// gone takes every result below it out of the index, since a directory moved
/// out of the tree is reported alone, never the files inside it.
///
/// Nor is the path an event names taken as the whole change: kqueue reports a
/// change to a directory by naming the first entry it holds no watch for. So
/// a directory an event names is announced as changed, and so is the parent
/// of any path that was created, removed, or renamed; the thread reads each
/// one itself. A path that is gone is announced as gone first, so a directory
/// created again in its place is followed as a new one. A directory a removal
/// or rename names is announced as gone even when a directory stands at its
/// path again: the one the report is about left, so the one there now is new.
/// A directory whose link count changed is announced as relinked: on kqueue,
/// notify then drops the watches at and below it and adds them again, and the
/// thread reads that part of the tree once they are back. Every path is applied
/// in delivery order, because skipping a later event can leave the index at an
/// intermediate state.
fn handle_fs_event(event: &Event, index: &RwLock<WorkspaceIndex>, sentinel: &BackendSentinel) {
    let entries_change = match event.kind {
        EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_)) => {
            true
        }
        EventKind::Modify(_) => false,
        _ => return,
    };
    let mut idx = match write_index(index) {
        Ok(guard) => guard,
        Err(error) => {
            report_watcher_error(&WatcherError::Index(error));
            return;
        }
    };
    let report = report_on(event.kind);
    for path in &event.paths {
        match (path.is_dir(), path.is_file(), report) {
            (true, _, Report::Left) => sentinel.vanished(path),
            (true, _, Report::Relinked) => sentinel.relinked(path),
            (true, _, Report::Changed) => sentinel.announce(path),
            (false, true, _) => reindex_changed_files(std::slice::from_ref(path), &mut idx),
            (false, false, _) => {
                idx.remove_file(path);
                sentinel.vanished(path);
            }
        }
        if let Some(parent) = path.parent().filter(|_| entries_change) {
            sentinel.announce(parent);
        }
    }
}

/// What an event says about one of its paths.
#[derive(Debug, Clone, Copy)]
enum Report {
    /// What was at the path left it: removed, or renamed away. Whatever is
    /// there now arrived later.
    Left,
    /// The path's link count changed. kqueue reports a directory this way when
    /// a subdirectory comes or goes.
    Relinked,
    /// Anything else.
    Changed,
}

/// What an event of `kind` says about its paths.
///
/// A rename away is the `From` end that inotify and Windows report. A rename
/// that names both ends follows a report of each end alone. kqueue names no
/// end, and its report is taken as a change: on kqueue, a directory that
/// arrives where another left makes notify watch the parent's tree again, and
/// the read of that tree finds it.
fn report_on(kind: EventKind) -> Report {
    match kind {
        EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
            Report::Left
        }
        EventKind::Modify(ModifyKind::Any) => Report::Relinked,
        _ => Report::Changed,
    }
}

/// Reindex `paths` in one pass, marking each one that fails degraded and
/// warning about it.
pub(super) fn reindex_changed_files(paths: &[PathBuf], index: &mut WorkspaceIndex) {
    for (path, source) in index.reindex_files(paths) {
        index.mark_file_degraded(path, &source);
        report_watcher_error(&WatcherError::Reindex {
            path: path.to_string_lossy().into(),
            source,
        });
    }
}

/// Warn on stderr: the MCP protocol owns stdout.
pub(super) fn report_watcher_error(error: &WatcherError) {
    drop(writeln!(std::io::stderr(), "warning: {error}"));
}
