//! Starting the watcher, and the handle that stops it.

use std::mem;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher, WatcherKind};

use super::adopt::Adopter;
use super::events::{contain_panic, handle_notification, report_watcher_error};
use super::{BackendHealth, BackendSentinel, WatcherError};
use crate::index::{PlanScope, WatchTarget, WorkspaceIndex, read_index, write_index};

/// A running watcher over the shared index. Dropping it stops watching.
pub struct IndexWatcher {
    backend: Option<Arc<Mutex<RecommendedWatcher>>>,
    health: BackendHealth,
}

/// Everything the notify callback owns.
struct CallbackState {
    index: Arc<RwLock<WorkspaceIndex>>,
    sentinel: BackendSentinel,
}

impl CallbackState {
    /// Handle one notification, containing any panic so the backend's thread
    /// survives it.
    fn handle(&self, notification: Result<Event, notify::Error>) {
        if let Err(error) =
            contain_panic(|| handle_notification(notification, &self.index, &self.sentinel))
        {
            report_watcher_error(&error);
        }
    }
}

/// Begin watching every file the index holds: Rust sources, build scripts,
/// non-Rust sources, and manifests.
///
/// The registrations come from [`WorkspaceIndex::watch_plan`]. A thread of its
/// own follows the directories they cover: told which ones changed, it reads
/// each one and adopts what it does not follow yet, planning a new directory,
/// registering its watches, and indexing what it holds. notify's `watch` waits
/// on the backend's thread, so the callback cannot register them itself.
///
/// Every notification is handled under [`contain_panic`], so a panic never
/// ends the backend's thread, and a lock it poisoned is recovered on the next
/// access. A directory the plan cannot read is recorded as degraded.
pub fn start_watcher(index: &Arc<RwLock<WorkspaceIndex>>) -> Result<IndexWatcher, WatcherError> {
    let plan = read_index(index)
        .map_err(WatcherError::Index)?
        .watch_plan(PlanScope::Workspace);
    {
        let mut idx = write_index(index).map_err(WatcherError::Index)?;
        for unreadable in &plan.unreadable {
            idx.mark_file_degraded(&unreadable.path, &unreadable.error);
        }
    }

    let (directories, announced) = mpsc::channel();
    let (health, sentinel) = BackendHealth::with_sentinel(directories);
    let state = CallbackState {
        index: Arc::clone(index),
        sentinel,
    };
    let mut backend = notify::recommended_watcher(move |notification| state.handle(notification))?;
    for target in registrations(&plan.targets, RecommendedWatcher::kind()) {
        register(&mut backend, target)?;
    }

    let backend = Arc::new(Mutex::new(backend));
    let adopter = Adopter::new(Arc::downgrade(&backend), Arc::clone(index), plan.targets);
    thread::Builder::new()
        .name(String::from("pedant-mcp directories"))
        .spawn(move || adopter.run(announced))
        .map_err(WatcherError::Spawn)?;
    Ok(IndexWatcher {
        backend: Some(backend),
        health,
    })
}

/// The planned targets a backend of kind `backend` needs registered.
///
/// A [`WatchTarget::File`] is for kqueue alone. inotify and Windows report a
/// write to a file through the watch on its directory, so registering the file
/// too would report one save twice and reindex it twice.
pub fn registrations(
    targets: &[WatchTarget],
    backend: WatcherKind,
) -> impl Iterator<Item = &WatchTarget> {
    let file_watches = backend == WatcherKind::Kqueue;
    targets
        .iter()
        .filter(move |target| file_watches || !matches!(target, WatchTarget::File(_)))
}

/// Register one planned target with the backend.
pub(super) fn register(
    backend: &mut RecommendedWatcher,
    target: &WatchTarget,
) -> Result<(), notify::Error> {
    match target {
        WatchTarget::Tree(path) => backend.watch(path, RecursiveMode::Recursive),
        WatchTarget::Directory(path) | WatchTarget::File(path) => {
            backend.watch(path, RecursiveMode::NonRecursive)
        }
    }
}

impl IndexWatcher {
    /// Stop watching, and report whether the watcher served the whole run.
    ///
    /// Returns [`WatcherError::BackendStopped`] when the backend's thread died
    /// while the server ran: the index stopped following the tree then, which
    /// is not a healthy run. Stopping never panics.
    pub fn shut_down(mut self) -> Result<(), WatcherError> {
        self.release()
    }

    /// Drop the backend, unless its thread is dead.
    ///
    /// notify's drop sends its thread a shutdown message and unwraps the send,
    /// so dropping a backend whose thread died panics. A dead backend is
    /// therefore forgotten rather than dropped; its descriptors go with the
    /// process. A live one is dropped under [`contain_panic`], in case the
    /// thread died after the check.
    fn release(&mut self) -> Result<(), WatcherError> {
        let Some(backend) = self.backend.take() else {
            return Ok(());
        };
        match self.health.stopped() {
            true => {
                mem::forget(backend);
                Err(WatcherError::BackendStopped)
            }
            false => contain_panic(|| drop(backend)),
        }
    }
}

impl Drop for IndexWatcher {
    /// Stop watching on every path, warning when the run was not healthy.
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            report_watcher_error(&error);
        }
    }
}
