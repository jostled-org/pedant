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

/// The callback's link to the rest of the watcher.
///
/// It announces each directory created after startup to the thread that
/// plans and registers its watches, and its drop during a panic records that
/// the backend's thread died.
#[derive(Debug)]
pub struct BackendSentinel {
    stopped: Arc<AtomicBool>,
    new_directories: Sender<PathBuf>,
}

impl BackendHealth {
    /// A healthy state, and the sentinel that reports into it. New
    /// directories the sentinel announces go to `new_directories`.
    pub fn with_sentinel(new_directories: Sender<PathBuf>) -> (Self, BackendSentinel) {
        let stopped = Arc::new(AtomicBool::new(false));
        let sentinel = BackendSentinel {
            stopped: Arc::clone(&stopped),
            new_directories,
        };
        (Self { stopped }, sentinel)
    }

    /// Whether the thread holding the sentinel unwound from a panic.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl BackendSentinel {
    /// Hand a directory created after startup to the thread that watches it.
    pub fn announce(&self, directory: &Path) {
        if self.new_directories.send(directory.to_path_buf()).is_err() {
            report_watcher_error(&WatcherError::NewDirectoryUnwatched {
                path: directory.to_string_lossy().into(),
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
