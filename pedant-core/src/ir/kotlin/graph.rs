//! How a file's own top-level types connect, for `mixed-concerns`.
//!
//! Two types connect when one names the other anywhere in its declaration, or
//! when one top-level function, property, or script statement names both. Each
//! declaration has a hub: the type it declares, or the first type it names.
//! Every other type it names connects to the hub, which joins them all.

use std::collections::{BTreeMap, BTreeSet};

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::code_children;

use super::facts::KotlinTypeGraph;
use super::syntax::{child_of_kind, is_first_name, is_label, text_of_kind};

/// The type the top-level declaration under visit connects others to.
#[derive(Debug, Clone, Copy)]
enum Hub {
    /// It is no code: an import, a package header, or a file annotation.
    Closed,
    /// It has named no type yet.
    Unnamed,
    Type(usize),
}

/// The file's top-level types, and the connections seen so far.
pub(super) struct Connections<'s> {
    source: &'s [u8],
    /// Each type's name and its place in name order.
    types: BTreeMap<&'s str, usize>,
    edges: BTreeSet<(usize, usize)>,
    hub: Hub,
}

impl<'s> Connections<'s> {
    /// The types `root` declares. They are read before the walk, because a
    /// declaration may name a type the file states further down.
    pub(super) fn new(root: Node<'_>, source: &'s [u8]) -> Self {
        let names: BTreeSet<&str> = code_children(root)
            .filter_map(|declaration| declared_type(declaration, source))
            .collect();
        Self {
            source,
            types: names
                .into_iter()
                .enumerate()
                .map(|(index, name)| (name, index))
                .collect(),
            edges: BTreeSet::new(),
            hub: Hub::Closed,
        }
    }

    /// Read the node under visit, at `depth` in `holder`.
    pub(super) fn visit(&mut self, node: Node<'_>, depth: usize, holder: Option<Node<'_>>) {
        if depth == 1 {
            self.open(node);
        }
        if !holder.is_some_and(|holder| names_a_type(node, holder)) {
            return;
        }
        let Some(&named) = self.types.get(unescaped(node_text(node, self.source))) else {
            return;
        };
        match self.hub {
            Hub::Closed => {}
            Hub::Unnamed => self.hub = Hub::Type(named),
            Hub::Type(hub) if hub == named => {}
            Hub::Type(hub) => {
                self.edges.insert((hub.min(named), hub.max(named)));
            }
        }
    }

    /// Start a top-level declaration.
    fn open(&mut self, node: Node<'_>) {
        self.hub = match node.kind() {
            // The grammar states an accessor beside the property it belongs to.
            "getter" | "setter" | "line_comment" | "multiline_comment" => self.hub,
            "package_header" | "import_list" | "import_header" | "file_annotation" => Hub::Closed,
            _ => declared_type(node, self.source)
                .and_then(|name| self.types.get(name).copied())
                .map_or(Hub::Unnamed, Hub::Type),
        };
    }

    /// Everything seen, as the fact the file states.
    pub(super) fn into_fact(self) -> KotlinTypeGraph {
        KotlinTypeGraph {
            names: self.types.into_keys().map(Box::from).collect(),
            edges: self.edges.into_iter().collect(),
        }
    }
}

/// The name of the type or type alias a top-level declaration declares.
fn declared_type<'s>(declaration: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    matches!(
        declaration.kind(),
        "class_declaration" | "object_declaration" | "type_alias"
    )
    .then(|| text_of_kind(declaration, "type_identifier", source))
    .flatten()
    .map(unescaped)
}

/// Whether `node` is a name in a place that can name a type.
///
/// A name that its holder declares names nothing, and a name after a dot is a
/// member of what stands before it.
fn names_a_type(node: Node<'_>, holder: Node<'_>) -> bool {
    match (node.kind(), holder.kind()) {
        // Only the first part of a dotted name can be a type of this file.
        ("type_identifier", "user_type" | "anonymous_function") => {
            child_of_kind(holder, "type_identifier") == Some(node)
        }
        ("type_identifier", "callable_reference") | ("interpolated_identifier", _) => true,
        // `::B` is the constructor of B, and `x::B` is a member of x.
        ("simple_identifier", "callable_reference") => {
            holder.child(0).is_some_and(|first| first.kind() == "::")
        }
        // Each states its own name first, and then perhaps a value.
        ("simple_identifier", "class_parameter") => !is_first_name(node, holder),
        ("simple_identifier", "value_argument") => !is_label(node, holder),
        (
            "simple_identifier",
            "navigation_suffix"
            | "function_declaration"
            | "variable_declaration"
            | "parameter"
            | "parameter_with_optional_type"
            | "enum_entry"
            | "catch_block",
        ) => false,
        ("simple_identifier", _) => true,
        _ => false,
    }
}

/// A name without the backticks that may escape it.
fn unescaped(name: &str) -> &str {
    name.trim_matches('`')
}
