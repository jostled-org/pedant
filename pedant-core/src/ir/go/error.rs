//! Why a Go source has no facts.

use pedant_syntax::go::GoFactError;

/// Why a Go source has no facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GoParseError {
    /// The parser returned no tree at all.
    #[error("the Go parser returned no tree")]
    NoTree,
    /// The parser had to recover from a syntax error.
    #[error("Go syntax error at {line}:{column}")]
    Syntax {
        /// The 1-based line of the first error.
        line: usize,
        /// The 1-based column of the first error.
        column: usize,
    },
    /// The source states more than the Go inventory holds.
    #[error(transparent)]
    Inventory(#[from] GoFactError),
}
