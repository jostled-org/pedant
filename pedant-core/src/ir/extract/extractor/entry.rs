use syn::visit::Visit;

use crate::ir::facts::FileIr;
use crate::observe::{self, Observation};

#[cfg(feature = "semantic")]
use super::super::SemanticSourceMismatch;
use super::IrExtractor;

/// What `enrich` (built with the `semantic` feature) reads besides the extracted IR: the loaded workspace and
/// the text the tree was parsed from.
#[derive(Clone, Copy)]
pub struct SemanticInput<'a> {
    /// The loaded workspace the file belongs to.
    pub context: &'a crate::ir::semantic::SemanticContext,
    /// The text the syntax tree was parsed from. Its lines convert each
    /// character column of the tree to the byte column the context keys a
    /// resolved type by.
    pub source: &'a str,
}

/// Single-pass AST visitor that populates a [`FileIr`] from a parsed source file.
///
/// Syntax alone: `enrich`, built with the `semantic` feature, adds what semantic analysis knows.
pub fn extract(file_path: &str, syntax: &syn::File) -> FileIr {
    observe::record(Observation::SiteVisit(file_path));
    let mut extractor = IrExtractor::new(file_path);
    extractor.visit_file(syntax);
    extractor.finalize()
}

/// The second pass over an extracted [`FileIr`]: resolves type aliases, marks
/// `Copy` receivers, and copies the file's data flows from `semantic`'s
/// workspace.
///
/// Fails when the workspace read another text of the file than `semantic`'s
/// source: its answers describe that other text, so none is attached.
#[cfg(feature = "semantic")]
pub fn enrich(ir: &mut FileIr, semantic: SemanticInput<'_>) -> Result<(), SemanticSourceMismatch> {
    super::super::enrich::enrich_ir(ir, semantic.source, semantic.context)
}
