//! Fact storage and emit helpers for AST extraction.

mod entry;
mod gates;
mod state;
mod visited;

#[cfg(feature = "semantic")]
pub use entry::enrich;
pub use entry::{SemanticInput, extract};
pub(super) use state::IrExtractor;
pub(super) use visited::{TypeDefinition, ValueItem};
