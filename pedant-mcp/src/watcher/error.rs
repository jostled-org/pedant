use thiserror::Error;

use crate::index::IndexError;

/// Failure modes for the file watcher subsystem.
#[derive(Debug, Error)]
pub enum WatcherError {
    /// The shared index could not be read, or a poisoned lock could not be
    /// recovered by rebuilding it from disk.
    #[error("the index is unavailable: {0}")]
    Index(#[source] IndexError),
    /// The OS file notification layer reported an error.
    #[error("file watcher error: {0}")]
    Notify(#[from] notify::Error),
    /// Incremental reindex failed for a changed file.
    #[error("failed to reindex {path}: {source}")]
    Reindex {
        /// Path of the file that could not be reindexed.
        path: Box<str>,
        /// Underlying index update failure.
        source: IndexError,
    },
    /// Handling one notification panicked. The watcher keeps running.
    #[error("handling a file change panicked: {message}")]
    Panicked {
        /// The panic's message.
        message: Box<str>,
    },
    /// The notify backend's own thread stopped while the server ran, so the
    /// index stopped following the tree from that moment.
    #[error("the file watcher's backend thread stopped; the index no longer follows the tree")]
    BackendStopped,
    /// A change to a directory, or a path that is gone, could not be handed to
    /// the thread that follows directories, because that thread has stopped.
    #[error("{path} is not followed: the new-directory thread has stopped")]
    NewDirectoryUnwatched {
        /// The path whose change stays unfollowed.
        path: Box<str>,
    },
    /// The thread that watches directories created after startup could not
    /// start.
    #[error("failed to start the new-directory thread: {0}")]
    Spawn(#[source] std::io::Error),
}
