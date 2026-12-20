//! Small questions about one Kotlin node that more than one fact asks.
//!
//! The grammar states almost no field names, so a declaration's parts are read
//! by the kind of its direct children.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{children, sole};

/// The named children of `node` that are code rather than comments.
pub(super) fn code_children<'tree>(node: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    children(node).filter(|child| {
        child.is_named() && !matches!(child.kind(), "line_comment" | "multiline_comment")
    })
}

/// The one code child of `node`, if it has exactly one.
pub(super) fn sole_child(node: Node<'_>) -> Option<Node<'_>> {
    sole(code_children(node))
}

/// What `node` holds, with parentheses around it taken off.
pub(super) fn unparenthesized(node: Node<'_>) -> Node<'_> {
    let mut inner = node;
    while inner.kind() == "parenthesized_expression" {
        let Some(held) = sole_child(inner) else {
            break;
        };
        inner = held;
    }
    inner
}

/// The first direct child of `node` of `kind`, named or not.
pub(super) fn child_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    children(node).find(|child| child.kind() == kind)
}

/// The text of the first direct child of `node` of `kind`.
pub(super) fn text_of_kind<'s>(node: Node<'_>, kind: &str, source: &'s [u8]) -> Option<&'s str> {
    child_of_kind(node, kind).map(|child| node_text(child, source))
}

/// Whether a declaration carries the modifier `keyword`, such as `override`.
pub(super) fn has_modifier(declaration: Node<'_>, keyword: &str) -> bool {
    child_of_kind(declaration, "modifiers").is_some_and(|modifiers| {
        code_children(modifiers).any(|modifier| child_of_kind(modifier, keyword).is_some())
    })
}

/// The name a property declares. A destructuring declaration has several, and
/// so has none here.
pub(super) fn property_name<'s>(property: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    child_of_kind(property, "variable_declaration")
        .and_then(|variable| text_of_kind(variable, "simple_identifier", source))
}

/// The receiver and the member of a `navigation_expression`.
pub(super) fn member_parts<'tree, 's>(
    node: Node<'tree>,
    source: &'s [u8],
) -> Option<(Node<'tree>, &'s str)> {
    if node.kind() != "navigation_expression" {
        return None;
    }
    let receiver = code_children(node).next()?;
    let suffix = child_of_kind(node, "navigation_suffix")?;
    Some((receiver, text_of_kind(suffix, "simple_identifier", source)?))
}

/// Whether a call is given a lambda or an anonymous function, after its
/// parentheses or between them.
pub(super) fn takes_function(call: Node<'_>) -> bool {
    let Some(suffix) = child_of_kind(call, "call_suffix") else {
        return false;
    };
    let between = child_of_kind(suffix, "value_arguments")
        .into_iter()
        .flat_map(code_children)
        .filter_map(|argument| code_children(argument).last());
    child_of_kind(suffix, "annotated_lambda").is_some()
        || between
            .map(unlabelled)
            .any(|value| matches!(value.kind(), "lambda_literal" | "anonymous_function"))
}

/// What a label such as `l@` stands before.
fn unlabelled(value: Node<'_>) -> Node<'_> {
    match (value.kind(), child_of_kind(value, "label")) {
        ("prefix_expression", Some(_)) => code_children(value).last().unwrap_or(value),
        _ => value,
    }
}

/// The name a call calls: `f` in `f(…)`, and `m` in `x.m(…)`.
pub(super) fn call_name<'s>(call: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    let callee = code_children(call).next()?;
    match callee.kind() {
        "simple_identifier" => Some(node_text(callee, source)),
        _ => member_parts(callee, source).map(|(_, member)| member),
    }
}

/// Whether `node` is the name of the argument that `holder` states, as `a` is
/// in `f(a = b)`.
pub(super) fn is_label(node: Node<'_>, holder: Node<'_>) -> bool {
    holder.kind() == "value_argument"
        && child_of_kind(holder, "=").is_some()
        && is_first_name(node, holder)
}

/// Whether `node` is the first name directly in `holder`.
pub(super) fn is_first_name(node: Node<'_>, holder: Node<'_>) -> bool {
    child_of_kind(holder, "simple_identifier") == Some(node)
}
