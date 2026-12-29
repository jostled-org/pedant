//! Go facts, from one parse.
//!
//! [`extract_go`] reads imports, declarations, bindings, and calls from
//! `pedant_syntax::go::GoFileFacts`. It walks the same tree to measure body
//! lengths, collect [`ControlFlowFact`](crate::ir::ControlFlowFact) records,
//! and locate the sites each Go check examines. It rejects trees that
//! required parser recovery.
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
