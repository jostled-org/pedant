//! Why a Python source has no facts.

/// Why a Python source has no facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PythonParseError {
    /// The parser returned no tree at all.
    #[error("the Python parser returned no tree")]
    NoTree,
    /// The parser had to recover from a syntax error.
    #[error("Python syntax error at {line}:{column}")]
    Syntax {
        /// The 1-based line of the first error.
        line: usize,
        /// The 1-based column of the first error.
        column: usize,
    },
}
