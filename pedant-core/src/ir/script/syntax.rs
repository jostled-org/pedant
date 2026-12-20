//! Small questions about one tree-sitter node that more than one fact asks.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::contents::Part;
use crate::ir::tree::unparenthesized;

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

/// Whether `node` is a function with a body.
pub(super) fn is_function(node: Node<'_>) -> bool {
    FUNCTION_KINDS.contains(&node.kind())
}

/// Whether `node` is a function declared `async`.
pub(super) fn is_async_function(node: Node<'_>) -> bool {
    is_function(node) && node.child(0).is_some_and(|first| first.kind() == "async")
}

/// The object and member names of a `member_expression`, the object's only when
/// it is a plain name. A call chain holds every link before it, so reading each
/// object whole would cost the chain its length squared.
pub(super) fn member_parts<'s>(
    node: Node<'_>,
    source: &'s [u8],
) -> Option<(Option<&'s str>, &'s str)> {
    if node.kind() != "member_expression" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    Some((plain_name(object, source), node_text(property, source)))
}

/// What `node` adds to the function around it. A call is named by its last
/// name alone, as its receiver may hold a whole chain.
pub(super) fn part<'s>(node: Node<'_>, source: &'s [u8]) -> Option<Part<'s>> {
    let called = |field| {
        let callee = node.child_by_field_name(field)?;
        plain_name(callee, source).or_else(|| member_parts(callee, source).map(|(_, name)| name))
    };
    match node.kind() {
        "call_expression" => called("function").map(Part::Call),
        "new_expression" => called("constructor").map(Part::Call),
        "variable_declarator" => Some(Part::Binding),
        "type_identifier" | "predefined_type" => Some(Part::TypeName(node_text(node, source))),
        _ => None,
    }
}

/// The text of `node` when it is one name, or `this`.
pub(super) fn plain_name<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    matches!(node.kind(), "identifier" | "this").then(|| node_text(node, source))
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

/// The text of the callee of a call when it is a name or a member of one:
/// `$effect`, `$effect.pre`, `f`.
pub(super) fn callee_text<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    (node.kind() == "call_expression")
        .then(|| node.child_by_field_name("function"))
        .flatten()
        .filter(|callee| {
            let object = match callee.kind() {
                "member_expression" => callee.child_by_field_name("object"),
                _ => Some(*callee),
            };
            object.is_some_and(|object| object.kind() == "identifier")
        })
        .map(|callee| node_text(callee, source))
}
