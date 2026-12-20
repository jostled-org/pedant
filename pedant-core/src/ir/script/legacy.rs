//! The constructs a component's instance script and markup judge that a
//! module does not: Svelte 4 syntax, and a store where runes hold state.
//!
//! The same spellings mean nothing of the kind elsewhere. `export let` in a
//! module, or in a component's `<script module>`, exports a variable; a module
//! is where shared stores live. So the walk records them for every tree, and
//! only a component's instance script and markup keep them.

use pedant_syntax::tree_sitter::{Node, node_text, walk_descendants};

use crate::ir::IrSpan;
use crate::ir::tree::span_of;

use super::facts::{ScriptSite, ScriptSiteKind};

/// The Svelte 4 names for a component's props and slots.
const LEGACY_IDENTIFIERS: &[&str] = &["$$props", "$$restProps", "$$slots"];

/// The construct `node` states, if it is one.
pub(super) fn construct(node: Node<'_>, source: &[u8]) -> Option<ScriptSite> {
    let (kind, detail, at) = match node.kind() {
        "export_statement" => exported_let(node)?,
        "labeled_statement" => reactive_label(node, source)?,
        "identifier" => {
            let text = node_text(node, source);
            LEGACY_IDENTIFIERS.contains(&text).then_some((
                ScriptSiteKind::LegacySyntax,
                Some(text),
                span_of(node),
            ))?
        }
        "import_statement" => svelte_import(node, source)?,
        _ => return None,
    };
    Some(ScriptSite {
        kind,
        span: at,
        detail: detail.map(Box::from),
    })
}

/// A site kind, its spelling, and where it is reported.
type Found<'s> = (ScriptSiteKind, Option<&'s str>, IrSpan);

/// `export let` or `export var`: a Svelte 4 prop.
fn exported_let(node: Node<'_>) -> Option<Found<'static>> {
    let declaration = node.child_by_field_name("declaration")?;
    let mutable = match declaration.kind() {
        "variable_declaration" => true,
        "lexical_declaration" => declaration
            .child_by_field_name("kind")
            .is_some_and(|kind| kind.kind() == "let"),
        _ => false,
    };
    mutable.then_some((
        ScriptSiteKind::LegacySyntax,
        Some("export let"),
        span_of(node),
    ))
}

/// `$:`: a Svelte 4 reactive statement.
fn reactive_label(node: Node<'_>, source: &[u8]) -> Option<Found<'static>> {
    let label = node.child_by_field_name("label")?;
    (node_text(label, source) == "$")
        .then(|| (ScriptSiteKind::LegacySyntax, Some("$:"), span_of(node)))
}

/// An import from `svelte/store`, or of `createEventDispatcher` from `svelte`.
fn svelte_import(node: Node<'_>, source: &[u8]) -> Option<Found<'static>> {
    let from = node.child_by_field_name("source")?;
    match node_text(from, source).trim_matches(['\'', '"']) {
        "svelte/store" => Some((ScriptSiteKind::StoreImport, None, span_of(node))),
        "svelte" => dispatcher_specifier(node, source).map(|at| {
            (
                ScriptSiteKind::LegacySyntax,
                Some("createEventDispatcher"),
                at,
            )
        }),
        _ => None,
    }
}

/// Where an import names `createEventDispatcher`, if it does.
fn dispatcher_specifier(node: Node<'_>, source: &[u8]) -> Option<IrSpan> {
    let mut found = None;
    walk_descendants(node, |descendant| {
        let imported = descendant.kind() == "import_specifier"
            && descendant
                .child_by_field_name("name")
                .is_some_and(|name| node_text(name, source) == "createEventDispatcher");
        found = found.or(imported.then(|| span_of(descendant)));
    });
    found
}
