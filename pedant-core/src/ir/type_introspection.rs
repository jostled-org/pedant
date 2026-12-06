use std::sync::Arc;

use proc_macro2::LineColumn;
use syn::{Expr, FnArg, ReturnType, Signature, Type};

/// Classifies a single-character binding name. Returns `Some(true)` if generic,
/// `Some(false)` if contextually allowed, `None` if the name is multi-character.
///
/// Judgment-only: `style/naming.rs` is the sole consumer. Its siblings below are
/// substrate, consumed by `ir/extract`, so the gate is per item.
#[cfg(feature = "checks")]
pub(crate) fn classify_single_char(
    name: &str,
    loop_depth: usize,
    has_arithmetic: bool,
) -> Option<bool> {
    match name {
        "i" | "j" | "k" | "n" => Some(loop_depth == 0),
        "x" | "y" | "z" => Some(!has_arithmetic),
        _ => None,
    }
}

/// Returns the first identifier in a pattern, without allocating the full list.
pub(crate) fn first_pat_ident(pat: &syn::Pat) -> Option<Box<str>> {
    let mut result = None;
    match visit_pat_idents(pat, &mut |name| {
        result = Some(name);
        std::ops::ControlFlow::Break(())
    }) {
        std::ops::ControlFlow::Continue(()) | std::ops::ControlFlow::Break(()) => {}
    }
    result
}

/// Visits every identifier in a pattern, calling `f` for each one.
/// Use this when early termination is not needed.
pub(crate) fn for_each_pat_ident(pat: &syn::Pat, f: &mut impl FnMut(Box<str>)) {
    match visit_pat_idents(pat, &mut |name| {
        f(name);
        std::ops::ControlFlow::Continue(())
    }) {
        std::ops::ControlFlow::Continue(()) | std::ops::ControlFlow::Break(()) => {}
    }
}

/// Visits each identifier in a pattern, calling `f` for each one.
/// Returns early if `f` returns `Break`.
pub(crate) fn visit_pat_idents(
    pat: &syn::Pat,
    f: &mut impl FnMut(Box<str>) -> std::ops::ControlFlow<()>,
) -> std::ops::ControlFlow<()> {
    match pat {
        syn::Pat::Ident(pi) => f(pi.ident.to_string().into_boxed_str()),
        syn::Pat::Tuple(pt) => visit_pat_ident_elems(pt.elems.iter(), f),
        syn::Pat::TupleStruct(pts) => visit_pat_ident_elems(pts.elems.iter(), f),
        syn::Pat::Struct(ps) => visit_pat_ident_elems(ps.fields.iter().map(|fp| &*fp.pat), f),
        syn::Pat::Slice(psl) => visit_pat_ident_elems(psl.elems.iter(), f),
        syn::Pat::Or(po) => visit_pat_ident_elems(po.cases.iter(), f),
        syn::Pat::Reference(pr) => visit_pat_idents(&pr.pat, f),
        syn::Pat::Type(pt) => visit_pat_idents(&pt.pat, f),
        _ => std::ops::ControlFlow::Continue(()),
    }
}

fn visit_pat_ident_elems<'a>(
    elems: impl Iterator<Item = &'a syn::Pat>,
    f: &mut impl FnMut(Box<str>) -> std::ops::ControlFlow<()>,
) -> std::ops::ControlFlow<()> {
    for elem in elems {
        visit_pat_idents(elem, f)?;
    }
    std::ops::ControlFlow::Continue(())
}

pub(crate) fn iter_expr_ident(expr: &Expr) -> Option<&syn::Ident> {
    match expr {
        Expr::Path(ep) if ep.path.segments.len() == 1 => Some(&ep.path.segments[0].ident),
        Expr::Reference(er) => iter_expr_ident(&er.expr),
        _ => None,
    }
}

pub(crate) fn is_refcounted_type(ty: &Type) -> bool {
    let ty = match ty {
        Type::Reference(r) => &r.elem,
        _ => ty,
    };
    type_path_last_segment(ty).is_some_and(|seg| seg.ident == "Arc" || seg.ident == "Rc")
}

pub(crate) fn contains_refcounted_type(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => path_contains_refcounted(tp),
        Type::Reference(r) => contains_refcounted_type(&r.elem),
        Type::Slice(s) => contains_refcounted_type(&s.elem),
        Type::Array(a) => contains_refcounted_type(&a.elem),
        Type::Tuple(t) => t.elems.iter().any(contains_refcounted_type),
        _ => false,
    }
}

fn path_contains_refcounted(tp: &syn::TypePath) -> bool {
    let Some(seg) = tp.path.segments.last() else {
        return false;
    };
    if seg.ident == "Arc" || seg.ident == "Rc" {
        return true;
    }
    let syn::PathArguments::AngleBracketed(args) = &seg.arguments else {
        return false;
    };
    args.args.iter().any(
        |arg| matches!(arg, syn::GenericArgument::Type(inner) if contains_refcounted_type(inner)),
    )
}

pub(crate) fn is_string_type(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "String"),
        Type::Reference(r) => r.mutability.is_some() && is_string_type(&r.elem),
        _ => false,
    }
}

pub(crate) fn type_path_last_segment(ty: &Type) -> Option<&syn::PathSegment> {
    match ty {
        Type::Path(tp) => tp.path.segments.last(),
        _ => None,
    }
}

pub(crate) fn first_type_arg(seg: &syn::PathSegment) -> Option<&Type> {
    type_args(seg).next()
}

/// The type arguments `seg` writes between angle brackets, in order.
fn type_args(seg: &syn::PathSegment) -> impl Iterator<Item = &Type> {
    let arguments = match &seg.arguments {
        syn::PathArguments::AngleBracketed(arguments) => Some(arguments),
        _ => None,
    };
    arguments
        .into_iter()
        .flat_map(|arguments| arguments.args.iter())
        .filter_map(as_type_arg)
}

fn as_type_arg(arg: &syn::GenericArgument) -> Option<&Type> {
    if let syn::GenericArgument::Type(ty) = arg {
        return Some(ty);
    }
    None
}

/// Each standard hashed collection, with the position of its hasher among
/// its type parameters.
const HASHED_COLLECTIONS: [(&str, usize); 2] = [("HashMap", 2), ("HashSet", 1)];

/// Every path the standard library offers its default hasher under. A written
/// path that ends one of them names it.
const RANDOM_STATE_PATHS: [&[&str]; 2] = [
    &["std", "collections", "hash_map", "RandomState"],
    &["std", "hash", "RandomState"],
];

/// Whether `name` is a standard hashed collection: `HashMap` or `HashSet`.
#[cfg(feature = "semantic")]
pub(crate) fn is_hashed_collection(name: &str) -> bool {
    HASHED_COLLECTIONS
        .iter()
        .any(|(collection, _)| name == *collection)
}

/// Whether `seg` is a `HashMap` or `HashSet` that hashes with the standard
/// default hasher: it writes its element types and leaves the hasher out, or
/// writes the hasher as the std `RandomState`.
///
/// A bare `RandomState` counts as the std one; a path that qualifies it any
/// other way, or a different hasher, does not.
pub(crate) fn hashes_with_random_state(seg: &syn::PathSegment) -> bool {
    let Some((_, position)) = HASHED_COLLECTIONS
        .iter()
        .find(|(collection, _)| seg.ident == collection)
    else {
        return false;
    };
    let arguments: Box<[&Type]> = type_args(seg).collect();
    match arguments.get(*position) {
        Some(hasher) => is_std_random_state(hasher),
        None => arguments.len() == *position,
    }
}

/// Whether `ty` names the standard library's `RandomState`.
fn is_std_random_state(ty: &Type) -> bool {
    match ty {
        Type::Path(written) if written.qself.is_none() => RANDOM_STATE_PATHS
            .iter()
            .any(|std_path| ends_std_path(&written.path, std_path)),
        _ => false,
    }
}

/// Whether `path` is `std_path` or a tail of it, with no generic arguments.
/// A path with a leading `::` names a crate, so it must be the whole of
/// `std_path`.
fn ends_std_path(path: &syn::Path, std_path: &[&str]) -> bool {
    let Some(start) = std_path.len().checked_sub(path.segments.len()) else {
        return false;
    };
    let anchored = path.leading_colon.is_none() || start == 0;
    anchored
        && std_path.get(start..).is_some_and(|tail| {
            tail.iter()
                .zip(&path.segments)
                .all(|(name, segment)| segment.ident == name && segment.arguments.is_none())
        })
}

/// Combined type-ref flags computed in a single type traversal.
pub(crate) struct TypeRefFlags {
    pub involves_dyn: bool,
    pub is_vec_box_dyn: bool,
    pub is_default_hasher: bool,
}

/// Compute all type-ref flags in a single pass over the type structure.
///
/// Replaces three separate functions (`involves_dyn_dispatch`, `is_vec_box_dyn`,
/// `is_default_hasher`) to avoid redundant `type_path_last_segment` lookups.
pub(crate) fn classify_type_ref(ty: &Type) -> TypeRefFlags {
    match ty {
        Type::TraitObject(_) => TypeRefFlags {
            involves_dyn: true,
            is_vec_box_dyn: false,
            is_default_hasher: false,
        },
        Type::Reference(r) => TypeRefFlags {
            involves_dyn: matches!(r.elem.as_ref(), Type::TraitObject(_)),
            is_vec_box_dyn: false,
            is_default_hasher: false,
        },
        _ => classify_type_ref_from_segment(ty),
    }
}

fn classify_type_ref_from_segment(ty: &Type) -> TypeRefFlags {
    let Some(seg) = type_path_last_segment(ty) else {
        return TypeRefFlags {
            involves_dyn: false,
            is_vec_box_dyn: false,
            is_default_hasher: false,
        };
    };

    let inner_is_trait_object =
        first_type_arg(seg).is_some_and(|inner| matches!(inner, Type::TraitObject(_)));

    let involves_dyn =
        (seg.ident == "Box" || seg.ident == "Arc" || seg.ident == "Rc") && inner_is_trait_object;

    let is_vec_box_dyn = seg.ident == "Vec" && check_vec_box_dyn(seg);

    let is_default_hasher = hashes_with_random_state(seg);

    TypeRefFlags {
        involves_dyn,
        is_vec_box_dyn,
        is_default_hasher,
    }
}

fn check_vec_box_dyn(vec_seg: &syn::PathSegment) -> bool {
    let Some(inner) = first_type_arg(vec_seg) else {
        return false;
    };
    let Some(inner_seg) = type_path_last_segment(inner) else {
        return false;
    };
    inner_seg.ident == "Box"
        && first_type_arg(inner_seg).is_some_and(|ty| matches!(ty, Type::TraitObject(_)))
}

pub(crate) fn get_type_span_start(ty: &Type) -> LineColumn {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .first()
            .map(|s| s.ident.span().start())
            .unwrap_or_else(|| LineColumn { line: 1, column: 0 }),
        Type::Reference(tr) => tr.and_token.span.start(),
        Type::Ptr(tp) => tp.star_token.span.start(),
        Type::Array(ta) => ta.bracket_token.span.open().start(),
        Type::Slice(ts) => ts.bracket_token.span.open().start(),
        Type::Tuple(tt) => tt.paren_token.span.open().start(),
        Type::Group(tg) => tg.group_token.span.start(),
        Type::Paren(tp) => tp.paren_token.span.open().start(),
        Type::ImplTrait(ti) => ti.impl_token.span.start(),
        Type::TraitObject(to) => to
            .bounds
            .first()
            .map(get_type_param_bound_span)
            .unwrap_or_else(|| LineColumn { line: 1, column: 0 }),
        Type::FnPtr(fp) => fp.fn_token.span.start(),
        Type::Never(tn) => tn.bang_token.span.start(),
        Type::Infer(ti) => ti.underscore_token.span.start(),
        Type::Macro(tm) => tm
            .mac
            .path
            .segments
            .first()
            .map(|s| s.ident.span().start())
            .unwrap_or_else(|| LineColumn { line: 1, column: 0 }),
        _ => LineColumn { line: 1, column: 0 },
    }
}

fn get_type_param_bound_span(bound: &syn::TypeParamBound) -> LineColumn {
    match bound {
        syn::TypeParamBound::Trait(tb) => tb
            .path
            .segments
            .first()
            .map(|s| s.ident.span().start())
            .unwrap_or_else(|| LineColumn { line: 1, column: 0 }),
        syn::TypeParamBound::Lifetime(lt) => lt.apostrophe.start(),
        _ => LineColumn { line: 1, column: 0 },
    }
}

/// Returns the first type name from a type (the first path segment), without
/// allocating the full list of recursively collected names.
pub(crate) fn first_type_name(ty: &Type) -> Option<Arc<str>> {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .first()
            .map(|seg| Arc::from(seg.ident.to_string())),
        Type::Reference(r) => first_type_name(&r.elem),
        Type::Tuple(t) => t.elems.iter().find_map(first_type_name),
        Type::Slice(s) => first_type_name(&s.elem),
        Type::Array(a) => first_type_name(&a.elem),
        _ => None,
    }
}

pub(crate) fn collect_type_names_into(ty: &Type, names: &mut Vec<Arc<str>>) {
    match ty {
        Type::Path(tp) => {
            names.extend(
                tp.path
                    .segments
                    .iter()
                    .map(|seg| Arc::from(seg.ident.to_string())),
            );
            for seg in &tp.path.segments {
                collect_segment_arg_type_names(seg, names);
            }
        }
        Type::Reference(r) => collect_type_names_into(&r.elem, names),
        Type::Tuple(t) => {
            for elem in &t.elems {
                collect_type_names_into(elem, names);
            }
        }
        Type::Slice(s) => collect_type_names_into(&s.elem, names),
        Type::Array(a) => collect_type_names_into(&a.elem, names),
        _ => {}
    }
}

/// Recurse into a path segment's angle-bracketed type arguments.
fn collect_segment_arg_type_names(seg: &syn::PathSegment, names: &mut Vec<Arc<str>>) {
    let syn::PathArguments::AngleBracketed(args) = &seg.arguments else {
        return;
    };
    args.args
        .iter()
        .filter_map(as_type_arg)
        .for_each(|inner| collect_type_names_into(inner, names));
}

pub(crate) fn collect_signature_type_names_into(sig: &Signature, names: &mut Vec<Arc<str>>) {
    for input in &sig.inputs {
        match input {
            FnArg::Typed(pat) => collect_type_names_into(&pat.ty, names),
            FnArg::Receiver(_) => {}
        }
    }
    if let ReturnType::Type(_, ty) = &sig.output {
        collect_type_names_into(ty, names);
    }
}
