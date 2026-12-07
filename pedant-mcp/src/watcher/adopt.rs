//! Following directories: the ones the watch began with, and each one created
//! after startup.
//!
//! No backend's report is taken as the list of what changed in a directory.
//! inotify and Windows add no watch for a subdirectory created inside a
//! directory watched one level at a time. kqueue adds one only for the entry
//! its report names, and it names the first entry of the changed directory it
//! holds no watch for, which need not be the entry that arrived. So the
//! callback tells this thread which directories changed and which paths are
//! gone, and this thread reads each changed directory itself.
//!
//! The callback cannot register watches: notify's `watch` waits on the
//! backend's thread, which is the thread running the callback.
//!
//! A subdirectory the watcher does not follow yet is planned, its watches
//! registered, and then everything it holds is indexed. Registering first
//! means a file written after the walk is still seen. A file the index lacks
//! is indexed, and gets a watch of its own where the backend needs one.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, RwLock, Weak};

use notify::{RecommendedWatcher, Watcher, WatcherKind};
use walkdir::WalkDir;

use super::events::{contain_panic, reindex_changed_file, report_watcher_error};
use super::handle::{register, registrations};
use super::{Announcement, WatcherError};
use crate::index::{WatchPlan, WatchTarget, WorkspaceIndex, read_entries, read_index, write_index};

/// The state of the thread that follows directories.
pub(super) struct Adopter {
    backend: Weak<Mutex<RecommendedWatcher>>,
    index: Arc<RwLock<WorkspaceIndex>>,
    /// Every target registered with the backend and not since gone.
    registered: Vec<WatchTarget>,
    /// Every directory the watcher follows: each one a registration covers,
    /// whether watched one level at a time or as part of a tree.
    followed: BTreeSet<PathBuf>,
}

impl Adopter {
    /// A thread state over the backend the handle owns, the shared index, and
    /// the targets already registered.
    pub(super) fn new(
        backend: Weak<Mutex<RecommendedWatcher>>,
        index: Arc<RwLock<WorkspaceIndex>>,
        registered: Vec<WatchTarget>,
    ) -> Self {
        let followed = directories_of(&registered);
        Self {
            backend,
            index,
            registered,
            followed,
        }
    }

    /// Apply each announcement until the callback that sends them is gone,
    /// which is when the backend has stopped.
    pub(super) fn run(mut self, announced: Receiver<Announcement>) {
        for announcement in announced {
            if let Err(error) = contain_panic(|| self.apply(announcement)) {
                report_watcher_error(&error);
            }
        }
    }

    /// Apply one announcement.
    fn apply(&mut self, announcement: Announcement) {
        match announcement {
            Announcement::Changed(directory) => self.reconcile(&directory),
            Announcement::Gone(path) => self.forget(&path),
        }
    }

    /// Bring what the watcher follows in `directory` in line with the disk.
    ///
    /// A directory the watcher does not follow, such as `target/` or one
    /// outside the workspace, is left alone. Each subdirectory not yet
    /// followed is adopted, and each file the index lacks is indexed. A
    /// followed subdirectory that is gone needs nothing here: its own watch,
    /// or its parent's, reports it gone.
    ///
    /// A directory that cannot be read is marked degraded, and a read that
    /// succeeds withdraws the mark. A directory that is gone is not marked: a
    /// change inside it can be announced after it went, and the report of its
    /// removal forgets it.
    fn reconcile(&mut self, directory: &Path) {
        if !self.followed.contains(directory) {
            return;
        }
        let (subdirectories, files) = match read_entries(directory) {
            Ok(entries) => entries,
            Err(_) if is_gone(directory) => return,
            Err(error) => {
                return change_index(&self.index, |idx| {
                    idx.mark_file_degraded(directory, &error);
                });
            }
        };
        change_index(&self.index, |idx| idx.clear_degraded(directory));
        let unfollowed: Vec<PathBuf> = subdirectories
            .into_iter()
            .filter(|subdirectory| !self.followed.contains(subdirectory))
            .collect();
        for subdirectory in unfollowed {
            self.adopt(&subdirectory);
        }
        self.index_lacking(&files);
    }

    /// Stop following `path` and everything below it, and drop the
    /// registrations held there: the watches went with what they watched, so
    /// a directory created again in its place is a new directory.
    fn forget(&mut self, path: &Path) {
        let below: Vec<PathBuf> = self
            .followed
            .range(path.to_path_buf()..)
            .take_while(|followed| followed.starts_with(path))
            .cloned()
            .collect();
        for followed in &below {
            self.followed.remove(followed);
        }
        self.registered
            .retain(|target| !target_path(target).starts_with(path));
    }

    /// Plan one directory the watcher does not follow yet, register its
    /// watches, then index what it holds.
    fn adopt(&mut self, directory: &Path) {
        let plan = match read_index(&self.index) {
            Ok(index) => index.watch_plan(Some(directory)),
            Err(error) => return report_watcher_error(&WatcherError::Index(error)),
        };
        self.register_plan(&plan.targets);
        self.followed.extend(directories_of(&plan.targets));
        index_plan(&self.index, directory, &plan);
    }

    /// Index each of `files` the index has not tried, and give each one it
    /// then holds or marks degraded its own watch where the backend needs one.
    ///
    /// A degraded file is not tried again here: its own watch reports the edit
    /// that fixes it, and trying it on every change to its directory would
    /// repeat a reindex that, for Rust under the `semantic` feature, loads the
    /// workspace while holding the index for writing.
    fn index_lacking(&mut self, files: &[PathBuf]) {
        let lacking: Vec<&PathBuf> = match read_index(&self.index) {
            Ok(index) => files.iter().filter(|file| !tried(&index, file)).collect(),
            Err(error) => return report_watcher_error(&WatcherError::Index(error)),
        };
        if lacking.is_empty() {
            return;
        }
        let indexed = index_files(&self.index, &lacking);
        self.register_plan(&indexed);
    }

    /// Register the targets the backend needs.
    ///
    /// On kqueue that is every one: it follows a new entry only when its
    /// report names it, and a path registered twice replaces the first watch
    /// rather than adding a second. On the other backends a registered tree
    /// already covers whatever is created below it, and a second watch there
    /// would report each change twice.
    fn register_plan(&mut self, targets: &[WatchTarget]) {
        let backend_kind = RecommendedWatcher::kind();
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
            .filter(|target| {
                backend_kind == WatcherKind::Kqueue || !covered(&self.registered, target)
            })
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

/// The path one target registers.
fn target_path(target: &WatchTarget) -> &Path {
    match target {
        WatchTarget::Tree(path) | WatchTarget::Directory(path) | WatchTarget::File(path) => path,
    }
}

/// Every directory `targets` cover: a directory watched one level at a time,
/// and each directory of a tree.
fn directories_of(targets: &[WatchTarget]) -> BTreeSet<PathBuf> {
    targets
        .iter()
        .flat_map(|target| match target {
            WatchTarget::Directory(path) => vec![path.clone()],
            WatchTarget::Tree(path) => WalkDir::new(path)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_dir())
                .map(walkdir::DirEntry::into_path)
                .collect(),
            WatchTarget::File(_) => Vec::new(),
        })
        .collect()
}

/// Whether a registered tree already covers `target`.
fn covered(registered: &[WatchTarget], target: &WatchTarget) -> bool {
    let path = target_path(target);
    registered.iter().any(|done| match done {
        WatchTarget::Tree(tree) => path.starts_with(tree),
        WatchTarget::Directory(_) | WatchTarget::File(_) => false,
    })
}

/// Whether the index holds a result for `file` or marks it degraded: either
/// way it has a role and was tried. A file with no role leaves neither.
fn tried(index: &WorkspaceIndex, file: &Path) -> bool {
    index.file_result(&file.to_string_lossy()).is_some() || index.is_degraded(file)
}

/// Index each of `files`, and give back a file watch for each one the index
/// then holds or marks degraded: each has a role, so its changes matter.
fn index_files(index: &RwLock<WorkspaceIndex>, files: &[&PathBuf]) -> Vec<WatchTarget> {
    let mut idx = match write_index(index) {
        Ok(guard) => guard,
        Err(error) => {
            report_watcher_error(&WatcherError::Index(error));
            return Vec::new();
        }
    };
    for file in files {
        reindex_changed_file(file, &mut idx);
    }
    files
        .iter()
        .filter(|file| tried(&idx, file))
        .map(|file| WatchTarget::File(file.to_path_buf()))
        .collect()
}

/// Whether `directory` is no longer a directory at its path: removed, or
/// replaced by something else. A path that cannot be examined is not gone:
/// it is unreadable.
fn is_gone(directory: &Path) -> bool {
    match fs::symlink_metadata(directory) {
        Ok(metadata) => !metadata.is_dir(),
        Err(error) => matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Apply `change` to the index, or report why it could not be held.
fn change_index(index: &RwLock<WorkspaceIndex>, change: impl FnOnce(&mut WorkspaceIndex)) {
    match write_index(index) {
        Ok(mut idx) => change(&mut idx),
        Err(error) => report_watcher_error(&WatcherError::Index(error)),
    }
}

/// Index every file the plan covers, and record what it could not read.
///
/// What the index held at or below the directory is dropped first: it was
/// read just now, and a directory created again in a gone one's place holds
/// only what the plan found.
fn index_plan(index: &RwLock<WorkspaceIndex>, directory: &Path, plan: &WatchPlan) {
    change_index(index, |idx| {
        idx.remove_file(directory);
        for unreadable in &plan.unreadable {
            idx.mark_file_degraded(&unreadable.path, &unreadable.error);
        }
        for file in &plan.files {
            reindex_changed_file(file, idx);
        }
    });
}
