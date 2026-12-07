//! Why a script has no facts.

use super::ScriptDialect;

/// Why a source has no facts.
///
/// A Svelte component's region reports a script error at its place in the
/// component, so a caller reads every position against the file it named.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScriptParseError {
    /// The parser returned no tree at all.
    #[error("the {dialect} parser returned no tree")]
    NoTree {
        /// The dialect the source was read as.
        dialect: ScriptDialect,
    },
    /// The parser had to recover from a syntax error.
    #[error("{dialect} syntax error at {line}:{column}")]
    Syntax {
        /// The dialect the source was read as.
        dialect: ScriptDialect,
        /// The 1-based line of the first error.
        line: usize,
        /// The 1-based column of the first error.
        column: usize,
    },
    /// The Svelte grammar could not read a component whole.
    #[error("{0}")]
    Component(pedant_syntax::svelte::ComponentError),
}
