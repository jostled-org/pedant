//! Which source a `mod` item selects, read from its own attributes.

use crate::ir::cfg::conditional_attribute;
use crate::ir::sites::DeclaredModulePath;

/// Every `#[path = "…"]` override a `mod` item selects, each marked with
/// whether a `cfg_attr` applies it.
///
/// A bare `#[path]` contributes one unconditional override. A `cfg_attr`
/// contributes the overrides it would apply, as conditional ones, because
/// mutually exclusive predicates are the ordinary way one module names a
/// source per platform or feature, and nothing here evaluates a predicate.
pub(super) fn declared_paths(attrs: &[syn::Attribute]) -> Box<[DeclaredModulePath]> {
    attrs.iter().flat_map(path_overrides).collect()
}

fn path_overrides(attr: &syn::Attribute) -> Vec<DeclaredModulePath> {
    match (
        attr.path().is_ident("path"),
        attr.path().is_ident("cfg_attr"),
    ) {
        (true, _) => declared(literal_value(&attr.meta), false).collect(),
        (_, true) => conditional_overrides(attr),
        _ => Vec::new(),
    }
}

/// The override `path` states, marked `conditional` or not.
fn declared(path: Option<Box<str>>, conditional: bool) -> impl Iterator<Item = DeclaredModulePath> {
    path.into_iter()
        .map(move |path| DeclaredModulePath { path, conditional })
}

/// The `path = "…"` overrides one `cfg_attr` applies.
///
/// The split between the predicate and the attributes it applies belongs to
/// [`conditional_attribute`], which the condition reader takes too: one
/// `cfg_attr` on a `mod` is read by both, and only the question asked of the
/// applied attributes differs. The predicate itself is ignored here, because
/// nothing at this tier evaluates one.
fn conditional_overrides(attr: &syn::Attribute) -> Vec<DeclaredModulePath> {
    let applied = match conditional_attribute(&attr.meta) {
        Some((_, attributes)) => attributes,
        None => return Vec::new(),
    };
    applied
        .iter()
        .filter(|meta| meta.path().is_ident("path"))
        .flat_map(|meta| declared(literal_value(meta), true))
        .collect()
}

fn literal_value(meta: &syn::Meta) -> Option<Box<str>> {
    let syn::Meta::NameValue(pair) = meta else {
        return None;
    };
    match &pair.value {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => Some(text.value().into_boxed_str()),
        _ => None,
    }
}
