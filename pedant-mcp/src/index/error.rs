use std::io::ErrorKind;
use std::path::PathBuf;

use pedant_core::ir::LineRange;
use pedant_core::lint::SourceStyleError;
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
    /// A JavaScript or TypeScript file's style could not be judged, because
    /// the grammar could not read it whole. Its capabilities are still indexed.
    #[error("failed to judge the style of {path}: {source}")]
    ScriptStyle {
        /// Path of the script.
        path: Box<str>,
        /// Where the grammar stopped reading it.
        source: pedant_core::ir::script::ScriptParseError,
    },
    /// A Go file's style could not be judged, because the grammar could not read
    /// it whole. Its capabilities are still indexed.
    #[error("failed to judge the Go style of {path}: {source}")]
    GoStyle {
        /// Path of the Go file.
        path: Box<str>,
        /// Where the grammar stopped reading it.
        source: pedant_core::ir::go::GoParseError,
    },
    /// A Python file's style could not be judged, because the grammar could not
    /// read it whole. Its capabilities are still indexed.
    #[error("failed to judge the Python style of {path}: {source}")]
    PythonStyle {
        /// Path of the Python file.
        path: Box<str>,
        /// Where the grammar stopped reading it.
        source: pedant_core::ir::python::PythonParseError,
    },
    /// A Kotlin file's style could not be judged, because the grammar could not
    /// read it whole. Its capabilities are still indexed.
    #[error("failed to judge the Kotlin style of {path}: {source}")]
    KotlinStyle {
        /// Path of the Kotlin file.
        path: Box<str>,
        /// Where the grammar stopped reading it.
        source: pedant_core::ir::kotlin::KotlinParseError,
    },
    /// Parts of a Bash file were not judged, because the grammar could not read
    /// them. The rest of the file is judged and indexed.
    #[error("Bash not judged in {path} at lines {}", joined(lines))]
    UnreadLines {
        /// Path of the Bash file.
        path: Box<str>,
        /// The lines of each part.
        lines: Box<[LineRange]>,
    },
}

impl IndexError {
    /// Why the style of the file at `path` could not be judged, under the
    /// variant of the file's own language.
    pub(super) fn style(path: &str, refusal: SourceStyleError) -> Self {
        let path = path.into();
        match refusal {
            SourceStyleError::Script(source) => Self::ScriptStyle { path, source },
            SourceStyleError::Go(source) => Self::GoStyle { path, source },
            SourceStyleError::Python(source) => Self::PythonStyle { path, source },
            SourceStyleError::Kotlin(source) => Self::KotlinStyle { path, source },
        }
    }

    /// The mark for a file whose `lines` no check judged, if it has any.
    pub(super) fn unread(path: &str, lines: Box<[LineRange]>) -> Option<Self> {
        (!lines.is_empty()).then(|| Self::UnreadLines {
            path: path.into(),
            lines,
        })
    }

    /// Whether the path the read named, or a directory on the way to it, was
    /// no longer there. Nothing at such a path is missing from the index, so
    /// it is gone rather than unreadable.
    pub fn names_a_vanished_path(&self) -> bool {
        let kind = match self {
            Self::Io { source, .. } => Some(source.kind()),
            Self::Walk { source, .. } => source.io_error().map(std::io::Error::kind),
            Self::Project { .. }
            | Self::RustAnalysis { .. }
            | Self::ScriptStyle { .. }
            | Self::GoStyle { .. }
            | Self::KotlinStyle { .. }
            | Self::PythonStyle { .. }
            | Self::UnreadLines { .. } => None,
        };
        matches!(kind, Some(ErrorKind::NotFound | ErrorKind::NotADirectory))
    }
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

/// Each run of `lines`, as a message lists them.
fn joined(lines: &[LineRange]) -> String {
    let runs: Vec<String> = lines.iter().map(LineRange::to_string).collect();
    runs.join(", ")
}
