//! The type references one walk records: every written type, nested ones
//! included, in the context its position sets.
//!
//! A parameter, return, or field type records each type it holds under that
//! context, so `Box<dyn Error>` inside `Result<(), Box<dyn Error>>` is a return
//! type reference of its own. A pointer type that reports the trait object it
//! points to (`&dyn T`, `Box<dyn T>`, `Arc<dyn T>`, `Rc<dyn T>`) owns that
//! trait object, so the bare `dyn T` inside it is recorded without reporting
//! dispatch a second time.

use syn::Type;

use crate::ir::facts::{TypeRefContext, TypeRefFact};
use crate::ir::type_introspection::{classify_type_ref, get_type_span_start};
use crate::pattern::extract_type_text;

use super::extractor::IrExtractor;
use super::syn_helpers::span_from;

/// Record `ty` in the current context, then run `walk` over its children.
///
/// The current context `None` records nothing, for the type a `self`
/// receiver implies.
pub(super) fn record_type(
    extractor: &mut IrExtractor,
    ty: &Type,
    walk: impl FnOnce(&mut IrExtractor),
) {
    let owns_trait_object = match extractor.type_context {
        Some(context) => push_type_ref(extractor, ty, context),
        None => false,
    };
    let outer = std::mem::replace(&mut extractor.dyn_reported_by_parent, owns_trait_object);
    walk(extractor);
    extractor.dyn_reported_by_parent = outer;
}

/// Run `visit` with types recorded under `context`, then restore the
/// enclosing context.
pub(super) fn with_type_context(
    extractor: &mut IrExtractor,
    context: Option<TypeRefContext>,
    visit: impl FnOnce(&mut IrExtractor),
) {
    let outer = std::mem::replace(&mut extractor.type_context, context);
    visit(extractor);
    extractor.type_context = outer;
}

/// Push one classified type reference. Returns whether `ty` is a pointer type
/// that reports the trait object it points to.
fn push_type_ref(extractor: &mut IrExtractor, ty: &Type, context: TypeRefContext) -> bool {
    let flags = classify_type_ref(ty);
    let is_trait_object = matches!(ty, Type::TraitObject(_));
    let reported_by_parent = extractor.dyn_reported_by_parent && is_trait_object;
    let containing_fn = extractor.fn_scope.current();
    extractor.type_refs.push(TypeRefFact {
        text: extract_type_text(ty),
        span: span_from(get_type_span_start(ty)),
        involves_dyn: flags.involves_dyn && !reported_by_parent,
        is_vec_box_dyn: flags.is_vec_box_dyn,
        is_default_hasher: flags.is_default_hasher,
        containing_fn,
        context,
    });
    flags.involves_dyn && !is_trait_object
}
