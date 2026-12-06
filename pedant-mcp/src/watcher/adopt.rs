//! Watching and indexing a directory created after startup.
//!
//! A directory watched one level at a time does not cover a new
//! subdirectory, and inotify and Windows add no watch for one on their own.
//! The callback cannot register it either: notify's `watch` waits on the
//! backend's thread, which is the thread running the callback. So the callback
//! announces each new directory, and this thread plans it, registers what the
//! plan gives, and then indexes everything the directory holds. Registering
//! first means a file written after the walk is still seen.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, RwLock, Weak};

use notify::{RecommendedWatcher, Watcher, WatcherKind};

use super::WatcherError;
use super::events::{contain_panic, reindex_changed_file, report_watcher_error};
use super::handle::{register, registrations};
use crate::index::{WatchPlan, WatchTarget, WorkspaceIndex, read_index, write_index};

/// The state of the new-directory thread.
pub(super) struct Adopter {
    backend: Weak<Mutex<RecommendedWatcher>>,
    index: Arc<RwLock<WorkspaceIndex>>,
    registered: Vec<WatchTarget>,
}

impl Adopter {
    /// A thread state over the backend the handle owns, the shared index, and
    /// the targets already registered.
    pub(super) fn new(
        backend: Weak<Mutex<RecommendedWatcher>>,
        index: Arc<RwLock<WorkspaceIndex>>,
        registered: Vec<WatchTarget>,
    ) -> Self {
        Self {
            backend,
            index,
            registered,
        }
    }

    /// Adopt each announced directory until the callback that announces them
    /// is gone, which is when the backend has stopped.
    pub(super) fn run(mut self, announced: Receiver<PathBuf>) {
        for directory in announced {
            if let Err(error) = contain_panic(|| self.adopt(&directory)) {
                report_watcher_error(&error);
            }
        }
    }

    /// Plan one new directory, register its watches, then index what it holds.
    fn adopt(&mut self, directory: &Path) {
        let plan = match read_index(&self.index) {
            Ok(index) => index.watch_plan(Some(directory)),
            Err(error) => return report_watcher_error(&WatcherError::Index(error)),
        };
        self.register_plan(&plan.targets);
        index_plan(&self.index, directory, &plan);
    }

    /// Register the targets no earlier tree already covers.
    ///
    /// kqueue needs none: it watches every new entry of a watched directory
    /// itself, recursively, and a second watch would report each change twice.
    fn register_plan(&mut self, targets: &[WatchTarget]) {
        let backend_kind = RecommendedWatcher::kind();
        if backend_kind == WatcherKind::Kqueue {
            return;
        }
        let Some(backend) = self.backend.upgrade() else {
            return;
        };
        // A registration that panicked was contained; the backend it left is
        // still the one to register with.
        let mut backend = match backend.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let fresh: Vec<WatchTarget> = registrations(targets, backend_kind)
            .filter(|target| !covered(&self.registered, target))
            .cloned()
            .collect();
        for target in fresh {
            match register(&mut backend, &target) {
                Ok(()) => self.registered.push(target),
                Err(error) => report_watcher_error(&WatcherError::Notify(error)),
            }
        }
    }
}

/// Whether a registered tree already covers `target`.
fn covered(registered: &[WatchTarget], target: &WatchTarget) -> bool {
    let path = match target {
        WatchTarget::Tree(path) | WatchTarget::Directory(path) | WatchTarget::File(path) => path,
    };
    registered.iter().any(|done| match done {
        WatchTarget::Tree(tree) => path.starts_with(tree),
        WatchTarget::Directory(_) | WatchTarget::File(_) => false,
    })
}

/// Index every file the plan covers, and record what it could not read.
///
/// The directory's own degraded mark, if it had one, is cleared first: it was
/// read just now.
fn index_plan(index: &RwLock<WorkspaceIndex>, directory: &Path, plan: &WatchPlan) {
    let mut idx = match write_index(index) {
        Ok(guard) => guard,
        Err(error) => return report_watcher_error(&WatcherError::Index(error)),
    };
    idx.remove_file(directory);
    for unreadable in &plan.unreadable {
        idx.mark_file_degraded(&unreadable.path, &unreadable.error);
    }
    for file in &plan.files {
        reindex_changed_file(file, &mut idx);
    }
}
