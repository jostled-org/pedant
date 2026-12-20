//! Small questions about Python nodes.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::contents::Part;
use crate::ir::tree::{code_children, sole_child};

/// The part of a body that `node` is, for a fingerprint.
pub(super) fn part<'s>(node: Node<'_>, source: &'s [u8]) -> Option<Part<'s>> {
    match node.kind() {
        "call" => Some(Part::Call(last_name(
            node.child_by_field_name("function")?,
            source,
        ))),
        "assignment" | "augmented_assignment" => Some(Part::Binding),
        "type" => Some(Part::TypeName(node_text(node, source))),
        _ => None,
    }
}

/// The last name of a dotted name, or the text of anything else.
pub(super) fn last_name<'s>(node: Node<'_>, source: &'s [u8]) -> &'s str {
    node.child_by_field_name("attribute")
        .map_or_else(|| node_text(node, source), |name| node_text(name, source))
}

/// Whether `node` is a dotted name: a name, or an attribute of one.
pub(super) fn is_dotted(node: Node<'_>) -> bool {
    let mut part = node;
    while part.kind() == "attribute" {
        let Some(object) = part.child_by_field_name("object") else {
            return false;
        };
        part = object;
    }
    part.kind() == "identifier"
}

/// Whether a statement only states a docstring or holds a place.
pub(super) fn is_placeholder(statement: Node<'_>) -> bool {
    match statement.kind() {
        "pass_statement" => true,
        "expression_statement" => {
            sole_child(statement).is_some_and(|held| matches!(held.kind(), "string" | "ellipsis"))
        }
        _ => false,
    }
}

/// Whether a statement is a docstring.
pub(super) fn is_docstring(statement: Node<'_>) -> bool {
    statement.kind() == "expression_statement"
        && sole_child(statement).is_some_and(|held| held.kind() == "string")
}

/// The statements of a block.
pub(super) fn statements<'tree>(block: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    code_children(block)
}

/// The names that a target of an assignment, a `for`, or a `with` binds: a
/// name, or the names of a pattern of them.
pub(super) fn bound_names<'tree>(target: Node<'tree>) -> Vec<Node<'tree>> {
    let mut names = Vec::new();
    let mut open = vec![target];
    while let Some(part) = open.pop() {
        match part.kind() {
            "identifier" => names.push(part),
            "pattern_list" | "tuple_pattern" | "list_pattern" | "as_pattern_target" => {
                open.extend(code_children(part));
            }
            _ => {}
        }
    }
    names
}

/// The name a parameter binds.
pub(super) fn parameter_name(parameter: Node<'_>) -> Option<Node<'_>> {
    match parameter.kind() {
        "identifier" => Some(parameter),
        "default_parameter" | "typed_default_parameter" => parameter.child_by_field_name("name"),
        _ => code_children(parameter).find(|child| child.kind() == "identifier"),
    }
}
