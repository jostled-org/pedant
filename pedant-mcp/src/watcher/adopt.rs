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
//! registered, and then everything it holds is indexed and read again, for
//! what arrived between the plan's read and the watch. A file the index
//! lacks gets a watch of its own where the backend needs one, and then is
//! indexed. Registering first means a write after the read is still seen.
//!
//! Some changes are never reported. On kqueue, when a subdirectory comes or
//! goes, notify drops the watches at and below its parent after the drain and
//! adds them again, and a change there before they are back raises nothing.
//! So once notify is done, this thread reads that part of the tree again.
//! A report can also arrive after the path it names has changed again: a
//! report that a followed directory left forgets it even when a directory
//! stands at its path, and the read of its parent that follows adopts that
//! directory as the new one it is.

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
use crate::index::{
    PlanScope, WatchPlan, WatchTarget, WorkspaceIndex, read_entries, read_index, write_index,
};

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
            Announcement::Rewatched(directory) => self.rewatch(&directory),
        }
    }

    /// Read again what the watcher follows at and below `directory` once the
    /// backend has added its watches there again. Only kqueue drops them, and
    /// elsewhere this is a change to the directory's entries.
    fn rewatch(&mut self, directory: &Path) {
        match RecommendedWatcher::kind() {
            WatcherKind::Kqueue => self.resync(directory),
            _ => self.reconcile(directory),
        }
    }

    /// Read again each followed directory and each file the index holds at or
    /// below `directory`, after notify has added its watches there again.
    ///
    /// A change before the watches were back was never reported, and is read
    /// here. A change after them is reported. Each directory is reconciled, so
    /// a subdirectory that came is adopted, and each file is read again, or
    /// dropped if it went.
    fn resync(&mut self, directory: &Path) {
        let directories = self.followed_at_or_below(directory);
        let files = match read_index(&self.index) {
            Ok(index) => indexed_at_or_below(&index, directory),
            Err(error) => return report_watcher_error(&WatcherError::Index(error)),
        };
        if directories.is_empty() && files.is_empty() {
            return;
        }
        self.await_backend(directory);
        for followed in &directories {
            self.reconcile(followed);
        }
        change_index(&self.index, |idx| {
            for file in &files {
                refresh(file, idx);
            }
        });
    }

    /// Wait until the backend has finished the drain in progress and added
    /// its watches again.
    ///
    /// notify's thread serves a command only once that is done, and an unwatch
    /// of a path it cannot hold is a command that changes nothing: no path
    /// holds a NUL byte, so notify refuses it, and the refusal is the answer.
    fn await_backend(&self, directory: &Path) {
        let unheld = directory.join("\0");
        with_backend(&self.backend, |backend| drop(backend.unwatch(&unheld)));
    }

    /// Bring what the watcher follows in `directory` in line with the disk.
    ///
    /// A directory the watcher does not follow, such as `target/` or one
    /// outside the workspace, is left alone. Each subdirectory not yet
    /// followed is adopted, and each file the index lacks is indexed. A
    /// followed subdirectory that is gone needs nothing here: the report that
    /// it went forgets it. On kqueue that report can be lost, and the
    /// directory then stays followed; a directory created at its path is
    /// still watched, because notify watches the whole tree again when a
    /// subdirectory comes, and still read, by the read of that tree.
    ///
    /// A directory that cannot be read is marked degraded, and a read that
    /// succeeds withdraws the mark. A directory that is gone is not marked: a
    /// change inside it can be announced after it went. What the index held
    /// below it is dropped by the report that it went, or by the read of the
    /// tree it was in.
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
    /// a directory at its path now, created again or put there unseen, is a
    /// new directory.
    fn forget(&mut self, path: &Path) {
        for followed in &self.followed_at_or_below(path) {
            self.followed.remove(followed);
        }
        self.registered
            .retain(|target| !target_path(target).starts_with(path));
    }

    /// Each followed directory at or below `path`, parents first.
    fn followed_at_or_below(&self, path: &Path) -> Vec<PathBuf> {
        self.followed
            .range(path.to_path_buf()..)
            .take_while(|followed| followed.starts_with(path))
            .cloned()
            .collect()
    }

    /// Plan one directory the watcher does not follow yet, register its
    /// watches, index what it holds, then read each directory it now follows
    /// again.
    ///
    /// The plan reads the directory before its watches are held, and no
    /// backend reports what was created in it between that read and the
    /// watch. The read after the watch finds it.
    fn adopt(&mut self, directory: &Path) {
        let plan = match read_index(&self.index) {
            Ok(index) => index.watch_plan(PlanScope::NewDirectory(directory)),
            Err(error) => return report_watcher_error(&WatcherError::Index(error)),
        };
        self.register_plan(&plan.targets);
        let adopted = directories_of(&plan.targets);
        self.followed.extend(adopted.iter().cloned());
        index_plan(&self.index, directory, &plan);
        for followed in &adopted {
            self.reconcile(followed);
        }
    }

    /// Give each of `files` the index has not tried and a crate gives a role
    /// its own watch where the backend needs one, then index it.
    ///
    /// The watch comes first: notify reports a write only once the watch is
    /// held, and a write between a read and a later watch would never reach
    /// the index.
    ///
    /// A degraded file is not tried again here: its own watch reports the edit
    /// that fixes it, and trying it on every change to its directory would
    /// repeat a reindex that, for Rust under the `semantic` feature, loads the
    /// workspace while holding the index for writing.
    fn index_lacking(&mut self, files: &[PathBuf]) {
        let plan = match read_index(&self.index) {
            Ok(index) => {
                let lacking: Vec<PathBuf> = files
                    .iter()
                    .filter(|file| !tried(&index, file))
                    .cloned()
                    .collect();
                index.watch_plan(PlanScope::NewFiles(&lacking))
            }
            Err(error) => return report_watcher_error(&WatcherError::Index(error)),
        };
        if plan.files.is_empty() {
            return;
        }
        self.register_plan(&plan.targets);
        change_index(&self.index, |idx| {
            for file in &plan.files {
                reindex_changed_file(file, idx);
            }
        });
    }

    /// Register the targets the backend needs and does not hold yet.
    ///
    /// On kqueue that is every one: it follows a new entry only when its
    /// report names it, and a path registered twice replaces the first watch
    /// rather than adding a second. On the other backends a registered tree
    /// already covers whatever is created below it, and a second watch there
    /// would report each change twice. A target already registered is held
    /// until the report that its path went: a file a path override keeps out
    /// of the index is never tried, so it is planned again on each change to
    /// its directory.
    fn register_plan(&mut self, targets: &[WatchTarget]) {
        let backend_kind = RecommendedWatcher::kind();
        let fresh: Vec<WatchTarget> = registrations(targets, backend_kind)
            .filter(|target| !self.registered.contains(target))
            .filter(|target| {
                backend_kind == WatcherKind::Kqueue || !covered(&self.registered, target)
            })
            .cloned()
            .collect();
        let registered = &mut self.registered;
        with_backend(&self.backend, |backend| {
            for target in fresh {
                match register(backend, &target) {
                    Ok(()) => registered.push(target),
                    Err(error) => report_watcher_error(&WatcherError::Notify(error)),
                }
            }
        });
    }
}

/// Run `work` with the backend, unless the handle that owns it is gone.
///
/// A registration that panicked was contained; the backend it left is still
/// the one to register with.
fn with_backend(
    backend: &Weak<Mutex<RecommendedWatcher>>,
    work: impl FnOnce(&mut RecommendedWatcher),
) {
    let Some(backend) = backend.upgrade() else {
        return;
    };
    let mut backend = match backend.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    work(&mut backend);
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

/// Whether `directory` is no longer a directory at its path: removed, or
/// replaced by something else. A path that cannot be examined is not gone:
/// it is unreadable.
fn is_gone(directory: &Path) -> bool {
    match fs::symlink_metadata(directory) {
        Ok(metadata) => !metadata.is_dir(),
        Err(error) => matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Every file at or below `directory` that the index holds a result for or
/// marks degraded, each once, in path order. A path no crate holds has
/// neither: the index drops it when it reads it.
fn indexed_at_or_below(index: &WorkspaceIndex, directory: &Path) -> BTreeSet<PathBuf> {
    index
        .crate_names()
        .flat_map(|name| {
            let held = index.crate_files(name).into_iter().flatten();
            let marked = index.crate_degraded_files(name).into_iter().flatten();
            held.map(|(path, _)| path)
                .chain(marked.map(|(path, _)| path))
        })
        .map(PathBuf::from)
        .filter(|path| path.starts_with(directory))
        .collect()
}

/// Read `file` again, or drop it if it went. A directory there now is left to
/// the reconcile that reads it.
fn refresh(file: &Path, index: &mut WorkspaceIndex) {
    match fs::metadata(file) {
        Ok(metadata) if metadata.is_dir() => {}
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            index.remove_file(file);
        }
        Ok(_) | Err(_) => reindex_changed_file(file, index),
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
