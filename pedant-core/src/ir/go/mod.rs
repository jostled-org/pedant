//! Go facts, from one parse.
//!
//! [`extract_go`](crate::ir::go::extract_go) parses a source once. Its imports,
//! declarations, bindings, and calls come from the one Go inventory,
//! `pedant_syntax::go::GoFileFacts`. One walk over the same tree reads what
//! that inventory does not state: control flow in the Rust IR's own
//! [`ControlFlowFact`] vocabulary, how long each
//! body is, and the single sites each Go check is about. It refuses a tree the
//! parser had to recover, so no check ever judges code the parser guessed at.
//!
//! These are facts, not opinions: no type here knows a threshold or a switch.

mod callables;
mod discards;
mod error;
mod extract;
mod facts;
mod generated;
mod goroutines;
mod known;
mod loops;
mod names;
mod nesting;
mod panics;
mod sites;

pub use error::GoParseError;
pub use extract::extract_go;
pub use facts::{GoCallable, GoFacts, GoSite, GoSiteKind, GoType};
pub use generated::is_generated_go;
