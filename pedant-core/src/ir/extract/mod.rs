//! Extract [`FileIr`](crate::ir::FileIr) from a Rust syntax tree in one pass.
//!
//! The traversal is split by responsibility: `extractor` owns fact storage
//! and traversal context, `visitor` is the `syn` dispatch that drives it,
//! `fn_scope` classifies bindings inside the function body under traversal,
//! `sites` owns the authoritative definition and reference inventory, and
//! `site_visitor` turns syntax nodes into those sites. `imports` performs the
//! one `use`-tree walk, `use_paths` projects the flat capability path list from
//! the resulting sites, `paths` renders ranges and path spellings, and `extent`
//! reads the range one declaration occupies from its own boundary tokens.
//! `syn_helpers` holds the stateless AST queries the others share.
//! `unsafe_sites` records the three `unsafe` constructs and their callables.
//! `module_paths` reads the source a `mod` item selects, and `receivers` holds
//! the local binding types one function body established. `nesting` walks the
//! two constructs whose parts sit at different nesting levels: an `if` chain
//! and a `for` loop.
//! `type_refs` records every written type in the context its position sets.
//! `impls`, `type_edges`, and `locals` are fact owners with no traversal state
//! of their own: what an `impl` block contributes, the pairwise type edges a
//! definition contributes, and what a `let` binding contributes.
//! `fingerprint` and `enrich` are post-passes over the finished IR;
//! `enrich` refuses, with `mismatch`'s error, a workspace that read another
//! text of the file. `source_columns` converts between the IR's character
//! columns and the byte columns semantic analysis counts. `parse` is
//! the one route into the traversal, so every production parse is observed
//! wherever it was requested from.

mod attributes;
mod call_forms;
#[cfg(feature = "semantic")]
mod enrich;
mod extent;
mod extractor;
mod fn_scope;
mod impls;
mod imports;
mod locals;
mod mismatch;
mod module_paths;
mod nesting;
mod parse;
mod path_bindings;
mod paths;
mod receivers;
mod site_visitor;
mod sites;
#[cfg(feature = "semantic")]
mod source_columns;
mod syn_helpers;
mod type_edges;
mod type_refs;
mod unsafe_sites;
mod use_paths;
mod visitor;

pub use super::fingerprint::compute_fingerprints;
#[cfg(feature = "semantic")]
pub use extractor::enrich;
pub use extractor::{SemanticInput, extract};
pub use mismatch::SemanticSourceMismatch;
#[cfg(feature = "checks")]
pub(crate) use parse::parse_source;
pub(crate) use parse::{ParseCompatibility, parse_source_for_edition};
