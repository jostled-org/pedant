use std::path::PathBuf;

use thiserror::Error;

/// Failure modes during workspace indexing.
#[derive(Debug, Error)]
pub enum IndexError {
    /// Disk I/O failure.
    #[error("failed to read {path}: {source}")]
    Io {
        /// Absolute path of the unreadable file.
        path: Box<str>,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A crate directory could not be walked.
    #[error("failed to walk {path}: {source}")]
    Walk {
        /// The crate directory whose walk failed.
        path: Box<str>,
        /// Underlying traversal error, naming the entry that failed.
        source: walkdir::Error,
    },
    /// The shared Cargo project authority rejected the workspace.
    #[error("failed to load the Cargo project: {source}")]
    Project {
        /// Underlying project-loading failure.
        #[source]
        source: pedant_core::resolution::rust::RustProjectError,
    },
    /// A Rust source file could not be analyzed: it does not parse, or the
    /// semantic workspace holds another text of it.
    #[error("failed to analyze Rust source {path}: {source}")]
    RustAnalysis {
        /// Path of the source file.
        path: Box<str>,
        /// Why the analysis failed.
        source: pedant_core::AnalyzeError,
    },
}

/// A directory, or an entry inside one, that could not be read.
///
/// Indexing and watch planning keep going past it: the rest of the crate is
/// still served, and the index records the path as degraded with this error,
/// so the gap is visible rather than a reason to stop.
#[derive(Debug)]
pub struct Unreadable {
    /// The path that could not be read.
    pub path: PathBuf,
    /// Why it could not be read.
    pub error: IndexError,
}
