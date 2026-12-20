//! Which Kotlin nodes add a nesting level.

use pedant_syntax::tree_sitter::Node;

use crate::ir::ControlFlowKind;
use crate::ir::nesting::{Construct, Else};
use crate::ir::tree::{children, code_children};

/// The construct `node` is, if it is one that nests.
pub(super) fn construct(node: Node<'_>) -> Option<Construct<'_>> {
    match node.kind() {
        "if_expression" => Some(Construct::If {
            clause: false,
            otherwise: otherwise(node),
        }),
        "when_expression" => Some(Construct::Whole(ControlFlowKind::Match)),
        "for_statement" => Some(Construct::Body(
            ControlFlowKind::ForLoop,
            children(node).find(|child| child.kind() == "control_structure_body"),
        )),
        "while_statement" | "do_while_statement" => {
            Some(Construct::Whole(ControlFlowKind::WhileLoop))
        }
        "try_expression" => Some(Construct::Whole(ControlFlowKind::Try)),
        _ => None,
    }
}

/// The `else` of an `if`. An `else` with an empty statement runs nothing, and
/// one with a brace before its `if` starts a chain of its own.
fn otherwise(branch: Node<'_>) -> Option<Else<'_>> {
    let mut rest = children(branch);
    let keyword = rest.find(|child| child.kind() == "else")?;
    let link = rest
        .find(|child| child.kind() == "control_structure_body")
        .and_then(|body| code_children(body).next())
        .filter(|statement| statement.kind() == "if_expression");
    Some(Else {
        keyword: Some(keyword),
        link,
        branches: 1,
    })
}
