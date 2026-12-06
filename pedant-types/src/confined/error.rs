//! Why a confined open refused.

use std::io;
use std::path::PathBuf;

/// Why a confined path could not be opened as the file the root holds.
#[derive(Debug, thiserror::Error)]
pub enum ConfinedOpenError {
    /// The file could not be opened or inspected, the requested path was not
    /// absolute or climbed by name, or a link on it was part of a loop.
    #[error("{0}")]
    Unreadable(#[source] io::Error),
    /// The path, or a link on it, led outside the root.
    #[error("the path resolved to {} outside the root", landing.display())]
    Escaped {
        /// Where the path landed, after every link on it was followed.
        landing: PathBuf,
    },
    /// Once the file was open, the path named a different file than the one
    /// the handle holds.
    ///
    /// Only the identity-checked open of a platform with no held-directory
    /// walk says this. The Unix walk opens the entry each step names, so it
    /// has no second lookup to compare the handle against.
    #[error("the file opened is not the file the path names beneath the root")]
    Replaced,
}
