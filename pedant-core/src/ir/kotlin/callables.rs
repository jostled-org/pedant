//! Functions, secondary constructors, and accessors: their names, parameters,
//! and bodies.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{children, code_children, lines_of, span_of};

use super::facts::KotlinCallable;
use super::syntax::{child_of_kind, text_of_kind};

/// The name an anonymous function has.
const ANONYMOUS: &str = "<anonymous>";

/// The callable fact `node` states, if it is a callable.
///
/// A lambda is none, as a Rust closure is none. An accessor without a body
/// declares a visibility, and nothing to judge.
pub(super) fn callable(node: Node<'_>, source: &[u8]) -> Option<KotlinCallable> {
    let name = match node.kind() {
        "function_declaration" => text_of_kind(node, "simple_identifier", source)?,
        "anonymous_function" => ANONYMOUS,
        "secondary_constructor" => "constructor",
        "getter" if has_body(node) => "get",
        "setter" if has_body(node) => "set",
        _ => return None,
    };
    Some(KotlinCallable {
        name: Box::from(name),
        span: span_of(node),
        param_count: parameters(node).count(),
        // Only the colon of a result type is a child of the callable itself,
        // except in a constructor, whose colon delegates to another.
        states_result: node.kind() != "secondary_constructor" && child_of_kind(node, ":").is_some(),
        body_line_count: body_lines(node),
    })
}

/// The names of a callable's value parameters.
pub(super) fn parameter_names<'s>(
    callable: Node<'_>,
    source: &'s [u8],
) -> impl Iterator<Item = &'s str> {
    parameters(callable).filter_map(|parameter| {
        child_of_kind(parameter, "simple_identifier").map(|name| node_text(name, source))
    })
}

/// A callable's value parameters. A setter states its one without a list.
fn parameters<'tree>(callable: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    let list = child_of_kind(callable, "function_value_parameters").unwrap_or(callable);
    children(list)
        .filter(|child| matches!(child.kind(), "parameter" | "parameter_with_optional_type"))
}

fn has_body(accessor: Node<'_>) -> bool {
    child_of_kind(accessor, "function_body").is_some()
}

/// The lines of a callable's body: a block brace to brace, and an expression
/// body from where its expression starts.
fn body_lines(callable: Node<'_>) -> usize {
    if let Some(body) = child_of_kind(callable, "function_body") {
        return expression_of(body).map_or_else(|| lines_of(body), lines_of);
    }
    // A secondary constructor states its block's braces itself.
    match (child_of_kind(callable, "{"), child_of_kind(callable, "}")) {
        (Some(open), Some(close)) => close.end_position().row - open.start_position().row + 1,
        _ => 0,
    }
}

/// The expression of an expression body.
pub(super) fn expression_of(body: Node<'_>) -> Option<Node<'_>> {
    child_of_kind(body, "=").and_then(|_| code_children(body).next())
}
