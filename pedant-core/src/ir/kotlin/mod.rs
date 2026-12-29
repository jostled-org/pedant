//! Kotlin facts, from one walk over a tree-sitter tree.
//!
//! [`extract_kotlin`] records callables, types, relationships between top-level
//! types, and the sites each Kotlin check examines. It represents control flow
//! with [`ControlFlowFact`](crate::ir::ControlFlowFact) and rejects trees that
//! required parser recovery.
//!
//! These are facts, not opinions: no type here knows a threshold or a switch.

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
