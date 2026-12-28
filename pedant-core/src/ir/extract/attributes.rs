//! Outer attributes that may transform a function and hide its callers.

use super::super::cfg::conditional_attribute;

/// Unknown attributes can rewrite a declaration even when it has no visible uses.
pub(super) fn may_expand(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| matches!(attr.style, syn::AttrStyle::Outer) && uncertain(&attr.meta, 0))
}

fn uncertain(meta: &syn::Meta, depth: u8) -> bool {
    let path = meta.path();
    match path.get_ident() {
        Some(name) if name == "cfg_attr" => conditional(meta, depth),
        Some(name) if name == "unsafe" => !known_unsafe(meta),
        Some(name) => !builtin(&name.to_string()),
        None => !known_tool(path),
    }
}

fn conditional(meta: &syn::Meta, depth: u8) -> bool {
    if depth >= 16 {
        return true;
    }
    match conditional_attribute(meta) {
        Some((_, attrs)) => attrs.is_empty() || attrs.iter().any(|attr| uncertain(attr, depth + 1)),
        None => true,
    }
}

fn known_unsafe(meta: &syn::Meta) -> bool {
    meta.require_list()
        .and_then(|list| list.parse_args::<syn::Meta>())
        .is_ok_and(|inner| {
            ["no_mangle", "export_name", "link_section", "naked"]
                .iter()
                .any(|name| inner.path().is_ident(name))
        })
}

fn known_tool(path: &syn::Path) -> bool {
    path.leading_colon.is_none()
        && path.segments.len() > 1
        && path.segments.first().is_some_and(|head| {
            matches!(
                head.ident.to_string().as_str(),
                "rustfmt" | "clippy" | "diagnostic" | "rustdoc"
            )
        })
}

fn builtin(name: &str) -> bool {
    matches!(
        name,
        "cfg"
            | "doc"
            | "allow"
            | "expect"
            | "warn"
            | "deny"
            | "forbid"
            | "deprecated"
            | "must_use"
            | "inline"
            | "cold"
            | "track_caller"
            | "test"
            | "bench"
            | "ignore"
            | "should_panic"
            | "target_feature"
            | "linkage"
            | "link_name"
            | "link_ordinal"
            | "link_section"
            | "no_mangle"
            | "export_name"
            | "naked"
            | "panic_handler"
            | "instruction_set"
            | "proc_macro"
            | "proc_macro_attribute"
            | "proc_macro_derive"
    )
}
