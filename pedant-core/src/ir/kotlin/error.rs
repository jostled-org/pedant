//! Why a Kotlin source has no facts.

/// Why a Kotlin source has no facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KotlinParseError {
    /// The parser returned no tree at all.
    #[error("the Kotlin parser returned no tree")]
    NoTree,
    /// The parser had to recover from a syntax error.
    #[error("Kotlin syntax error at {line}:{column}")]
    Syntax {
        /// The 1-based line of the first error.
        line: usize,
        /// The 1-based column of the first error.
        column: usize,
    },
}
