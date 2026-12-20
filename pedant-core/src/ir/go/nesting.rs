//! Which Go nodes add a nesting level, and which `if` is an error guard.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::ControlFlowKind;
use crate::ir::nesting::{Construct, Else};
use crate::ir::tree::{children, code_children, sole_child, unparenthesized};

/// The construct `node` is, if it is one that nests.
pub(super) fn construct(node: Node<'_>) -> Option<Construct<'_>> {
    match node.kind() {
        "if_statement" => Some(Construct::If {
            clause: false,
            otherwise: otherwise(node),
        }),
        "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
            Some(Construct::Whole(ControlFlowKind::Match))
        }
        "for_statement" => Some(Construct::Body(
            ControlFlowKind::ForLoop,
            node.child_by_field_name("body"),
        )),
        _ => None,
    }
}

/// The `else` of an `if`.
fn otherwise(branch: Node<'_>) -> Option<Else<'_>> {
    let mut rest = children(branch);
    let keyword = rest.find(|child| child.kind() == "else")?;
    Some(Else {
        keyword: Some(keyword),
        link: rest.find(|child| child.kind() == "if_statement"),
        branches: 1,
    })
}

/// Whether `node` is an `if` that only leaves when a name is not `nil`.
pub(super) fn is_error_guard(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "if_statement"
        && node.child_by_field_name("alternative").is_none()
        && node
            .child_by_field_name("condition")
            .is_some_and(|condition| tests_a_name_for_nil(unparenthesized(condition)))
        && node
            .child_by_field_name("consequence")
            .and_then(last_statement)
            .is_some_and(|last| leaves(last, source))
}

fn tests_a_name_for_nil(condition: Node<'_>) -> bool {
    let side = |field| condition.child_by_field_name(field).map(unparenthesized);
    let compares = condition
        .child_by_field_name("operator")
        .is_some_and(|operator| operator.kind() == "!=");
    let (Some(left), Some(right), true) = (side("left"), side("right"), compares) else {
        return false;
    };
    match (left.kind(), right.kind()) {
        ("nil", _) => is_name(right),
        (_, "nil") => is_name(left),
        _ => false,
    }
}

fn is_name(node: Node<'_>) -> bool {
    matches!(node.kind(), "identifier" | "selector_expression")
}

fn last_statement(block: Node<'_>) -> Option<Node<'_>> {
    sole_child(block).and_then(|list| code_children(list).last())
}

/// Whether control never goes past `statement`.
fn leaves(statement: Node<'_>, source: &[u8]) -> bool {
    match statement.kind() {
        "return_statement" | "break_statement" | "continue_statement" | "goto_statement" => true,
        "expression_statement" => sole_child(statement)
            .and_then(|call| call.child_by_field_name("function"))
            .is_some_and(|callee| node_text(callee, source) == "panic"),
        _ => false,
    }
}
