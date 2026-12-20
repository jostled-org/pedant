//! Kotlin facts, from one walk over a tree-sitter tree.
//!
//! [`extract_kotlin`](crate::ir::kotlin::extract_kotlin) parses a source and
//! reads, in one pass, what the Kotlin checks judge: control flow in the Rust
//! IR's own [`ControlFlowFact`] vocabulary,
//! callables, types, how the file's top-level types connect, and the single
//! sites each Kotlin check is about. It refuses a
//! tree the parser had to recover, so no check ever judges code the parser
//! guessed at.
//!
//! These are facts, not opinions: no type here knows a threshold or a switch.

mod around;
mod callables;
mod catches;
mod context;
mod declarations;
mod described;
mod error;
mod extensions;
mod extract;
mod facts;
mod found;
mod graph;
mod nesting;
mod sites;
mod source_set;
mod syntax;
mod types;
mod values;

pub use error::KotlinParseError;
pub use extract::extract_kotlin;
pub use facts::{
    CatchClause, CaughtType, KotlinCallable, KotlinFacts, KotlinSite, KotlinSiteKind, KotlinType,
    KotlinTypeGraph,
};
pub use source_set::{is_gradle_test_source, is_kotlin_script};
