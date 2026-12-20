//! Which Python nodes add a nesting level.

use pedant_syntax::tree_sitter::Node;

use crate::ir::ControlFlowKind;
use crate::ir::nesting::{Construct, clauses};

/// The construct `node` is, if it is one that nests. The `else` of a loop runs
/// beside its body, so only the body is inside.
pub(super) fn construct(node: Node<'_>) -> Option<Construct<'_>> {
    match node.kind() {
        "if_statement" => Some(Construct::If {
            clause: false,
            otherwise: clauses(node),
        }),
        "elif_clause" => Some(Construct::If {
            clause: true,
            otherwise: None,
        }),
        "match_statement" => Some(Construct::Whole(ControlFlowKind::Match)),
        "for_statement" => Some(Construct::Body(
            ControlFlowKind::ForLoop,
            node.child_by_field_name("body"),
        )),
        "while_statement" => Some(Construct::Body(
            ControlFlowKind::WhileLoop,
            node.child_by_field_name("body"),
        )),
        "try_statement" => Some(Construct::Whole(ControlFlowKind::Try)),
        _ => None,
    }
}
