//! Python facts, from one walk over a tree-sitter tree.
//!
//! [`extract_python`] records functions, classes, and the sites each Python
//! check examines. It represents control flow with
//! [`ControlFlowFact`](crate::ir::ControlFlowFact) and rejects trees that
//! required parser recovery.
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
