//! Where a value goes: into text, into a test, or on to another name.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{code_children, sole_child};

use super::syntax::{child_of_kind, member_parts, text_of_kind};

/// Calls on an exception that give text or a number about it.
const DESCRIPTIONS: &[&str] = &[
    "toString",
    "stackTraceToString",
    "getMessage",
    "getLocalizedMessage",
    "message",
    "code",
];

/// Whether a value inside `node`, which `holder` holds, stops there: the code
/// puts it into text, tests it, or reads one property of it. The `cause` is the
/// one property that carries a failure on.
pub(super) fn describes(node: Node<'_>, holder: Node<'_>, source: &[u8]) -> bool {
    match node.kind() {
        "interpolated_expression"
        | "check_expression"
        | "equality_expression"
        | "comparison_expression"
        | "when_condition" => true,
        // `when (val g = e)` gives the value another name.
        "when_subject" => child_of_kind(node, "variable_declaration").is_none(),
        "navigation_expression" => member_parts(node, source).is_some_and(|(_, member)| {
            let is_called = holder.kind() == "call_expression";
            member != "cause" && (!is_called || DESCRIPTIONS.contains(&member))
        }),
        // The outermost `+` answers for the whole chain.
        "additive_expression" => holder.kind() != "additive_expression" && joins_text(node),
        _ => holder.kind() == "if_expression" && node.kind() != "control_structure_body",
    }
}

/// Calls that put their argument into the exception they are called on.
const ATTACHMENTS: &[&str] = &["addSuppressed", "initCause"];

/// The names that `node` gives a value inside it to: those a property or a
/// `when` subject declares, or the variable it assigns.
pub(super) fn receivers<'s>(node: Node<'_>, source: &'s [u8]) -> Box<[&'s str]> {
    match node.kind() {
        "property_declaration" | "when_subject" => declared_names(node, source),
        "assignment" => child_of_kind(node, "directly_assignable_expression")
            .and_then(sole_child)
            .and_then(|target| plain_name(target, source))
            .into_iter()
            .collect(),
        _ => Box::default(),
    }
}

/// The exception that the call `node` attaches its argument to, if it has a
/// name.
pub(super) fn attached_to<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    let callee = code_children(node)
        .next()
        .filter(|_| node.kind() == "call_expression")?;
    let (exception, member) = member_parts(callee, source)?;
    plain_name(exception, source).filter(|_| ATTACHMENTS.contains(&member))
}

fn plain_name<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    (node.kind() == "simple_identifier").then(|| node_text(node, source))
}

/// The one name a declaration states, or each one it takes a value apart into.
fn declared_names<'s>(declaration: Node<'_>, source: &'s [u8]) -> Box<[&'s str]> {
    let parts = child_of_kind(declaration, "multi_variable_declaration").unwrap_or(declaration);
    code_children(parts)
        .filter(|part| part.kind() == "variable_declaration")
        .filter_map(|variable| text_of_kind(variable, "simple_identifier", source))
        .collect()
}

/// Whether a chain of `+` holds a string literal, which makes text of the rest.
fn joins_text(chain: Node<'_>) -> bool {
    let mut left = Some(chain);
    while let Some(sum) = left.filter(|sum| sum.kind() == "additive_expression") {
        if child_of_kind(sum, "string_literal").is_some() {
            return true;
        }
        left = code_children(sum).next();
    }
    false
}
