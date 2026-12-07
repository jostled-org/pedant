//! Small questions about one tree-sitter node that more than one fact asks.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::IrSpan;

/// The node kinds that begin a function body: a callback, a method, or a
/// declaration.
const FUNCTION_KINDS: &[&str] = &[
    "function_declaration",
    "generator_function_declaration",
    "function_expression",
    "generator_function",
    "arrow_function",
    "method_definition",
];

/// Where `node` starts: a 1-based line and a 0-based column, as [`IrSpan`]
/// states every position.
pub(super) fn span_of(node: Node<'_>) -> IrSpan {
    let start = node.start_position();
    IrSpan {
        line: start.row + 1,
        column: start.column,
    }
}

/// Whether `node` is a function with a body.
pub(super) fn is_function(node: Node<'_>) -> bool {
    FUNCTION_KINDS.contains(&node.kind())
}

/// Whether `node` is a function declared `async`.
pub(super) fn is_async_function(node: Node<'_>) -> bool {
    is_function(node) && node.child(0).is_some_and(|first| first.kind() == "async")
}

/// `node` with any parentheses around it taken off.
pub(super) fn unparenthesized(node: Node<'_>) -> Node<'_> {
    let mut inner = node;
    while inner.kind() == "parenthesized_expression" {
        match code_children(inner).next() {
            Some(child) => inner = child,
            None => return inner,
        }
    }
    inner
}

/// The nearest ancestor of `node` that is not a pair of parentheses.
pub(super) fn parent_outside_parentheses(node: Node<'_>) -> Option<Node<'_>> {
    let mut parent = node.parent()?;
    while parent.kind() == "parenthesized_expression" {
        parent = parent.parent()?;
    }
    Some(parent)
}

/// The object text and member name of a `member_expression`.
pub(super) fn member_parts<'s>(node: Node<'_>, source: &'s [u8]) -> Option<(&'s str, &'s str)> {
    if node.kind() != "member_expression" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    Some((node_text(object, source), node_text(property, source)))
}

/// The first argument of a call or `new`, with its parentheses taken off.
pub(super) fn first_argument(node: Node<'_>) -> Option<Node<'_>> {
    let arguments = node.child_by_field_name("arguments")?;
    if arguments.kind() != "arguments" {
        return None;
    }
    let mut cursor = arguments.walk();
    let first = arguments
        .named_children(&mut cursor)
        .find(|child| child.kind() != "comment");
    first.map(unparenthesized)
}

/// The one code child of `node`, if it has exactly one.
pub(super) fn sole_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = code_children(node);
    match (children.next(), children.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// The text of the callee of a call: `$effect`, `$effect.pre`, `f`.
pub(super) fn callee_text<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    (node.kind() == "call_expression")
        .then(|| node.child_by_field_name("function"))
        .flatten()
        .map(|callee| node_text(callee, source))
}

/// The named children of `node` that are code rather than comments.
pub(super) fn code_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    // tree-sitter counts children in `usize` and indexes them in `u32`. It
    // stores byte offsets in `u32`, so no tree holds more nodes than that
    // width names, and the saturation never truncates.
    let count = u32::try_from(node.named_child_count()).unwrap_or(u32::MAX);
    (0..count)
        .filter_map(move |index| node.named_child(index))
        .filter(|child| child.kind() != "comment")
}
