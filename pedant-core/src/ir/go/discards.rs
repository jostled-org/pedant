//! Calls whose error goes to a blank or to nothing.

use pedant_syntax::go::{GoDeclarationFact, GoDeclarationKind, GoReferenceFact};
use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{children, code_children, sole, sole_child, unparenthesized};

use super::known;
use super::names::Names;

/// The calls `statement` drops the error of.
pub(super) fn discarded<'tree>(
    statement: Node<'tree>,
    names: &Names<'_, '_>,
    source: &[u8],
) -> Vec<Node<'tree>> {
    let at = statement.start_byte();
    let is_fallible = |call: &Node<'_>| {
        names.call(*call).is_some_and(|called| {
            names.is_from(known::FALLIBLE, (called.qualifier(), called.name()), at)
        })
    };
    if statement.kind() == "expression_statement" {
        return call(sole_child(statement))
            .filter(is_fallible)
            .into_iter()
            .collect();
    }
    let (targets, values) = sides(statement);
    let is_blank = |target: &Node<'_>| node_text(*target, source) == "_";
    if targets.len() != values.len() {
        return targets
            .last()
            .filter(|target| is_blank(target))
            .and_then(|_| call(sole(values.into_iter())))
            .filter(is_fallible)
            .into_iter()
            .collect();
    }
    targets
        .iter()
        .zip(values)
        .filter(|(target, _)| is_blank(target) && !states_other_type(statement, source))
        .filter_map(|(_, value)| call(Some(value)))
        .filter(|dropped| may_give_error(names.call(*dropped), names, at))
        .collect()
}

/// Whether a `var` states a type that is not `error` for what it drops, as
/// `var _ I = NewT()` does to ask the compiler a question: a value of that
/// type is no error.
fn states_other_type(statement: Node<'_>, source: &[u8]) -> bool {
    statement.kind() == "var_spec"
        && statement
            .child_by_field_name("type")
            .is_some_and(|stated| node_text(stated, source) != "error")
}

/// The names or places a statement gives values to, and the values.
fn sides(statement: Node<'_>) -> (Vec<Node<'_>>, Vec<Node<'_>>) {
    let list = |field| {
        statement
            .child_by_field_name(field)
            .into_iter()
            .flat_map(code_children)
            .collect()
    };
    match statement.kind() {
        // The type of a `var` stands beside its names, so only the `=` divides
        // the two sides.
        "var_spec" => {
            let names = children(statement)
                .take_while(|child| child.kind() != "=")
                .filter(|child| child.kind() == "identifier")
                .collect();
            (names, list("value"))
        }
        _ => (list("left"), list("right")),
    }
}

fn call(value: Option<Node<'_>>) -> Option<Node<'_>> {
    value
        .map(unparenthesized)
        .filter(|value| value.kind() == "call_expression")
        // `(*T)(x)` converts a value.
        .filter(|call| {
            call.child_by_field_name("function")
                .is_some_and(|callee| callee.kind() != "parenthesized_expression")
        })
}

/// Whether the one value a call gives may be an error. Only this file and Go
/// itself can say that it is not.
fn may_give_error(called: Option<&GoReferenceFact<'_>>, names: &Names<'_, '_>, at: usize) -> bool {
    let Some(name) = called
        .filter(|called| called.qualifier().is_none())
        .map(GoReferenceFact::name)
    else {
        return true;
    };
    match names.member(name, at) {
        Some(declared) => member_may_give_error(declared),
        None => !(known::ERRORLESS.contains(&name) && names.is_predeclared(name, at)),
    }
}

fn member_may_give_error(declared: &GoDeclarationFact<'_>) -> bool {
    match declared.kind() {
        GoDeclarationKind::Function => declared
            .result_type()
            .name()
            .is_some_and(|result| !known::ERRORLESS.contains(&result)),
        GoDeclarationKind::Variable => true,
        // A type converts a value.
        _ => false,
    }
}
