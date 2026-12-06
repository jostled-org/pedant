//! Second-pass enrichment of syntactic facts with resolved type information.
//!
//! The syntactic extractor can only see what a type annotation spells; this
//! pass asks rust-analyzer what it resolves to, which is what the alias,
//! dispatch, and `Copy`-receiver checks actually need. It also copies the
//! analysis's data flows into the IR, in the IR's character columns.

use std::sync::Arc;

use syn::Type;

use crate::ir::facts::{BindingFact, DataFlowFact, FileIr, IrSpan, MethodCallFact};
use crate::ir::semantic::{SemanticContext, SemanticFileAnalysis};
use crate::ir::type_introspection::{
    classify_type_ref, hashes_with_random_state, is_hashed_collection, is_refcounted_type,
    type_path_last_segment,
};

use super::mismatch::SemanticSourceMismatch;
use super::parse::parse_resolved_type;
use super::source_columns::SourceColumns;

/// Enrich IR facts with resolved type information from semantic analysis.
///
/// Calls `analyze_file` once to get the cached `SemanticFileAnalysis`, then
/// reads data flows and resolved types (from the eagerly populated cache)
/// without reparsing the file. `source` is the text the IR was extracted
/// from; its lines convert each position between the IR's character columns
/// and the analysis's byte columns.
///
/// Refuses when the analysis read another text than `source`: the workspace
/// loaded the file before it changed, so none of its answers describe this
/// text.
pub(super) fn enrich_ir(
    ir: &mut FileIr,
    source: &str,
    ctx: &SemanticContext,
) -> Result<(), SemanticSourceMismatch> {
    let Some(analysis) = ctx.analyze_file(&ir.file_path) else {
        return Ok(());
    };
    let mismatch = || SemanticSourceMismatch {
        file: Box::from(&*ir.file_path),
    };
    if !analysis.is_analysis_of(source) {
        return Err(mismatch());
    }

    let columns = SourceColumns::of(source);
    ir.data_flows = flows_in_characters(analysis.data_flows(), &columns).ok_or_else(mismatch)?;

    let resolved = ResolvedTypes {
        analysis: &analysis,
        columns: &columns,
    };
    enrich_bindings(&mut ir.bindings, &resolved);
    enrich_type_refs(ir, &resolved);
    enrich_method_calls(&mut ir.method_calls, &ir.bindings, &resolved);
    Ok(())
}

/// The analysis's data flows, each position converted to the IR's
/// character columns; `None` when a position lies outside the text, which
/// means the analysis did not read it.
fn flows_in_characters(
    flows: &[DataFlowFact],
    columns: &SourceColumns<'_>,
) -> Option<Arc<[DataFlowFact]>> {
    flows
        .iter()
        .map(|flow| {
            Some(DataFlowFact {
                source_span: span_in_characters(flow.source_span, columns)?,
                sink_span: span_in_characters(flow.sink_span, columns)?,
                ..flow.clone()
            })
        })
        .collect()
}

/// `span`, a byte-column position, with its column counted in characters.
fn span_in_characters(span: IrSpan, columns: &SourceColumns<'_>) -> Option<IrSpan> {
    Some(IrSpan {
        line: span.line,
        column: columns.char_column(span.line, span.column)?,
    })
}

/// The resolved type cache, read at `syn` positions.
struct ResolvedTypes<'a> {
    analysis: &'a SemanticFileAnalysis,
    columns: &'a SourceColumns<'a>,
}

impl ResolvedTypes<'_> {
    /// The display text rust-analyzer resolved at `span`.
    fn text(&self, span: IrSpan) -> Option<&str> {
        let column = self.columns.byte_column(span.line, span.column)?;
        self.analysis.resolve_type(span.line, column)
    }

    /// Whether rust-analyzer resolved the type at `span` to a `Copy` type.
    /// `false` when it resolved no type there.
    fn is_copy(&self, span: IrSpan) -> bool {
        let answer = self
            .columns
            .byte_column(span.line, span.column)
            .and_then(|column| self.analysis.resolved_type_is_copy(span.line, column));
        answer == Some(true)
    }
}

/// Resolve each annotated binding's type, and mark it refcounted by the rule
/// the syntax applies to a written annotation.
fn enrich_bindings(bindings: &mut [BindingFact], resolved: &ResolvedTypes<'_>) {
    for binding in bindings.iter_mut() {
        let Some(span) = binding.type_annotation_span else {
            continue;
        };
        let Some(text) = resolved.text(span) else {
            continue;
        };
        let refcounted = parse_resolved_type(text).is_ok_and(|ty| is_refcounted_type(&ty));
        binding.is_refcounted |= refcounted;
        binding.resolved_type = Some(Box::from(text));
    }
}

/// Classify each type reference's resolved type by the rule the syntax
/// applies to a written type, so an alias reports what it stands for.
///
/// The classification reads the resolved type's own outer form, so the types
/// that enclose a trait object or a map do not report it again. A resolved
/// bare trait object reports no dispatch: the pointer that holds it does.
/// A resolved type spells every defaulted parameter, so its hasher is read
/// rather than its parameters counted.
fn enrich_type_refs(ir: &mut FileIr, resolved: &ResolvedTypes<'_>) {
    for type_ref in ir.type_refs.iter_mut() {
        let Some(text) = resolved.text(type_ref.span) else {
            continue;
        };
        // A display text that is not Rust type syntax states nothing to classify.
        let Ok(ty) = parse_resolved_type(text) else {
            continue;
        };
        let flags = classify_type_ref(&ty);
        let is_trait_object = matches!(ty, Type::TraitObject(_));
        type_ref.involves_dyn |= flags.involves_dyn && !is_trait_object;
        type_ref.is_vec_box_dyn |= flags.is_vec_box_dyn;
        type_ref.is_default_hasher |= !writes_hashed_collection(&type_ref.text)
            && type_path_last_segment(&ty).is_some_and(hashes_with_random_state);
    }
}

/// Whether the written type `text` is itself a hashed collection. The syntax
/// read the hasher such a type writes by its path, which tells the std
/// `RandomState` from another hasher of that name; the resolved display does
/// not, so it never overrides that reading. `text` is the written type's token
/// text: a path type's name is the last `::` segment before any `<`.
fn writes_hashed_collection(text: &str) -> bool {
    let path = match text.split_once('<') {
        Some((path, _)) => path,
        None => text,
    };
    let name = match path.rsplit_once("::") {
        Some((_, name)) => name,
        None => path,
    };
    is_hashed_collection(name)
}

/// A binding by its containing function and name.
type BindingKey<'a> = (Option<usize>, &'a str);

/// A binding's resolved type, and whether rust-analyzer answers it is `Copy`.
type ResolvedBinding = (Arc<str>, bool);

/// Resolve method call receiver types using enriched binding data.
///
/// Looks up the receiver identifier's resolved type from the binding facts
/// already enriched by `enrich_ir`, and whether that type is `Copy` from the
/// same position of the resolved type cache: rust-analyzer's answer, so a
/// type that derives `Copy` counts as one.
fn enrich_method_calls(
    method_calls: &mut [MethodCallFact],
    bindings: &[BindingFact],
    resolved: &ResolvedTypes<'_>,
) {
    use std::collections::BTreeMap;

    let mut binding_types: BTreeMap<BindingKey<'_>, ResolvedBinding> = BTreeMap::new();
    for b in bindings {
        let (Some(text), Some(span)) = (b.resolved_type.as_deref(), b.type_annotation_span) else {
            continue;
        };
        binding_types
            .entry((b.containing_fn, &b.name))
            .or_insert_with(|| (Arc::from(text), resolved.is_copy(span)));
    }

    for mc in method_calls.iter_mut() {
        let Some(recv_ident) = mc.receiver_ident.as_deref() else {
            continue;
        };
        let Some((receiver_type, is_copy)) = binding_types.get(&(mc.containing_fn, recv_ident))
        else {
            continue;
        };
        mc.is_copy_receiver = *is_copy;
        mc.receiver_type = Some(Arc::clone(receiver_type));
    }
}
