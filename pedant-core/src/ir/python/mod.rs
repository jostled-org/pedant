//! Python facts, from one walk over a tree-sitter tree.
//!
//! [`extract_python`](crate::ir::python::extract_python) parses a source and
//! reads, in one pass, what the Python checks judge: control flow in the Rust
//! IR's own [`ControlFlowFact`] vocabulary,
//! functions, classes, and the single sites each Python check is about. It
//! refuses a tree the parser had to recover, so no check ever judges code the
//! parser guessed at.
//!
//! These are facts, not opinions: no type here knows a threshold or a switch.

mod callables;
mod error;
mod exceptions;
mod extract;
mod facts;
mod imports;
mod nesting;
mod scopes;
mod sites;
mod state;
mod syntax;

pub use error::PythonParseError;
pub use extract::extract_python;
pub use facts::{
    ExceptClause, PythonCallable, PythonClass, PythonFacts, PythonSite, PythonSiteKind,
};
