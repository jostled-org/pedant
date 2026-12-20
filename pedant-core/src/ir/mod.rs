/// What holds the node under visit, carried down one walk over a tree.
#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir"
))]
mod around;
/// Bash facts, from one walk over a tree-sitter tree.
#[cfg(feature = "bash-ir")]
pub mod bash;
/// Normalized `#[cfg(…)]` conditions carried by the site inventory.
pub(crate) mod cfg;
/// What the callables of a tree-sitter source hold, and their fingerprints.
#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir",
    feature = "script-ir"
))]
mod contents;
/// Data-flow findings produced by semantic enrichment.
pub mod dataflow;
/// A callable, a type and its methods, and a site, in each language read
/// from a tree-sitter tree.
#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir"
))]
mod extent;
/// Single-pass AST visitor that populates [`FileIr`] from a parsed source file.
pub mod extract;
/// IR data structures: fact types, spans, and enums.
pub mod facts;
/// Structural fingerprints of functions, in any language.
mod fingerprint;
/// Go facts, from one parse.
#[cfg(feature = "go-ir")]
pub mod go;
/// Kotlin facts, from one walk over a tree-sitter tree.
#[cfg(feature = "kotlin-ir")]
pub mod kotlin;
/// A run of lines.
mod line_range;
/// What adds a nesting level, and how deep each construct sits.
#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir"
))]
mod nesting;
/// Python facts, from one walk over a tree-sitter tree.
#[cfg(feature = "python-ir")]
pub mod python;
/// JavaScript and TypeScript facts, from one walk over a tree-sitter tree.
#[cfg(feature = "script-ir")]
pub mod script;
/// Adapter for `ra_ap_ide` semantic analysis (type resolution, trait queries).
///
/// Always available — the [`SemanticContext`](semantic::SemanticContext) type
/// is unconstructable without the `semantic` feature, but exists so that
/// `analyze()` can accept `Option<&SemanticContext>` unconditionally.
pub mod semantic;
/// The authoritative definition and reference site inventory.
pub mod sites;
/// Questions about a tree-sitter node that every language asks.
#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir",
    feature = "script-ir"
))]
mod tree;
pub(crate) mod type_introspection;

#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir",
    feature = "script-ir"
))]
pub use contents::CallableContents;
pub use dataflow::*;
#[cfg(any(
    feature = "bash-ir",
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir"
))]
pub use extent::{Callable, MethodOwner, Site};
#[cfg(feature = "semantic")]
pub use extract::enrich;
pub use extract::{SemanticInput, SemanticSourceMismatch, extract};
pub use facts::*;
pub use line_range::LineRange;
pub use sites::*;

/// The Rust path separator token used when building qualified paths.
pub(crate) const PATH_SEPARATOR: &str = "::";
