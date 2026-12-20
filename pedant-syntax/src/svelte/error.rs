//! Why a component has no regions.

use std::fmt;

/// Why a component has no regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentError {
    /// The parser returned no tree.
    NoTree,
    /// The Svelte grammar could not read the component whole.
    Syntax {
        /// One-based line of the first error, or of a place near it when the
        /// component made the grammar read it over and over.
        line: usize,
        /// One-based UTF-8 byte column of the same place.
        column: usize,
    },
}

impl fmt::Display for ComponentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTree => f.write_str("the Svelte parser returned no tree"),
            Self::Syntax { line, column } => write!(f, "Svelte syntax error at {line}:{column}"),
        }
    }
}

impl std::error::Error for ComponentError {}
