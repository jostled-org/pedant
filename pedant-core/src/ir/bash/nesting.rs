//! Which Bash nodes add a nesting level.

use pedant_syntax::tree_sitter::Node;

use crate::ir::ControlFlowKind;
use crate::ir::nesting::{Construct, clauses};

/// The construct `node` is, if it is one that nests. A loop over a list or a
/// range holds only its body; a `while` or an `until` holds its condition too.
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
        "case_statement" => Some(Construct::Whole(ControlFlowKind::Match)),
        "for_statement" | "c_style_for_statement" => Some(Construct::Body(
            ControlFlowKind::ForLoop,
            node.child_by_field_name("body"),
        )),
        "while_statement" => Some(Construct::Whole(ControlFlowKind::WhileLoop)),
        _ => None,
    }
}
