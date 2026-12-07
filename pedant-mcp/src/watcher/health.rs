//! Whether the notify backend's thread is still running.
//!
//! notify starts its event loop on a thread it does not guard and keeps no
//! handle to, so a panic inside notify itself, such as inotify's `poll failed`,
//! ends the loop with no report. The loop owns the callback, and the callback
//! owns a [`BackendSentinel`]. When the thread unwinds, the sentinel is dropped
//! while `thread::panicking()` holds, and that drop records the death. A
//! callback panic never gets this far: [`super::contain_panic`] catches it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;

use super::WatcherError;
use super::events::report_watcher_error;

/// The watcher's view of whether its backend thread died.
#[derive(Clone, Debug)]
pub struct BackendHealth {
    stopped: Arc<AtomicBool>,
}

/// What the callback tells the thread that follows directories.
///
/// The callback names paths, never what a directory now holds: kqueue reports
/// a change to a directory by naming the first entry it holds no watch for,
/// which need not be the entry that changed. So the thread reads the directory
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Announcement {
    /// The entries of this directory may have changed.
    Changed(PathBuf),
    /// What was at this path left it, and with it every watch held at or
    /// below it. Something else can be there now.
    Gone(PathBuf),
    /// A subdirectory of this directory came or went. On kqueue, notify then
    /// drops the watches at and below the directory and adds them again, and a
    /// change there before they are back is never reported.
    Rewatched(PathBuf),
}

impl Announcement {
    /// The path the announcement is about.
    fn path(&self) -> &Path {
        match self {
            Self::Changed(path) | Self::Gone(path) | Self::Rewatched(path) => path,
        }
    }
}

/// The callback's link to the rest of the watcher.
///
/// It tells the thread that follows directories which directories changed and
/// which paths are gone, and its drop during a panic records that the
/// backend's thread died.
#[derive(Debug)]
pub struct BackendSentinel {
    stopped: Arc<AtomicBool>,
    directories: Sender<Announcement>,
}

impl BackendHealth {
    /// A healthy state, and the sentinel that reports into it. What the
    /// sentinel announces goes to `directories`.
    pub fn with_sentinel(directories: Sender<Announcement>) -> (Self, BackendSentinel) {
        let stopped = Arc::new(AtomicBool::new(false));
        let sentinel = BackendSentinel {
            stopped: Arc::clone(&stopped),
            directories,
        };
        (Self { stopped }, sentinel)
    }

    /// Whether the thread holding the sentinel unwound from a panic.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl BackendSentinel {
    /// Tell the thread that follows directories that the entries of
    /// `directory` may have changed.
    pub fn announce(&self, directory: &Path) {
        self.send(Announcement::Changed(directory.to_path_buf()));
    }

    /// Tell the thread that follows directories that what was at `path` left.
    pub fn vanished(&self, path: &Path) {
        self.send(Announcement::Gone(path.to_path_buf()));
    }

    /// Tell the thread that follows directories that a subdirectory of
    /// `directory` came or went.
    pub fn relinked(&self, directory: &Path) {
        self.send(Announcement::Rewatched(directory.to_path_buf()));
    }

    /// Send one announcement, warning when the thread has stopped.
    fn send(&self, announcement: Announcement) {
        if let Err(refused) = self.directories.send(announcement) {
            report_watcher_error(&WatcherError::Unfollowed {
                path: refused.0.path().to_string_lossy().into(),
            });
        }
    }
}

impl Drop for BackendSentinel {
    /// Record a death, and warn: from here on the index answers from the tree
    /// as it was.
    fn drop(&mut self) {
        if thread::panicking() {
            self.stopped.store(true, Ordering::Release);
            report_watcher_error(&WatcherError::BackendStopped);
        }
    }
}
