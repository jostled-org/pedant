//! Bash facts, from one walk over a tree-sitter tree.
//!
//! [`extract_bash`](crate::ir::bash::extract_bash) parses a source and reads,
//! in one pass, what the Bash checks judge: control flow in the Rust IR's own
//! [`ControlFlowFact`] vocabulary, functions, and
//! the single sites each Bash check is about.
//!
//! The Bash grammar cannot read some valid Bash, so a file it reads in part is
//! not refused. Each top-level statement that holds code the parser guessed at
//! is left out of every fact and named in
//! [`unread`](crate::ir::bash::BashFacts::unread), so no check judges it and the
//! reader learns which lines went unjudged.
//!
//! These are facts, not opinions: no type here knows a threshold or a switch.

mod commands;
mod extract;
mod facts;
mod functions;
mod nesting;
mod sites;

pub use extract::extract_bash;
pub use facts::{BashCallable, BashFacts, BashSite, BashSiteKind};
