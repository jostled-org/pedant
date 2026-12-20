//! Small questions about a tree-sitter node that every language's facts ask.

use pedant_syntax::tree_sitter::Node;

use super::IrSpan;

/// The kinds the script and Kotlin grammars give a comment.
const COMMENT_KINDS: &[&str] = &["comment", "line_comment", "multiline_comment"];

/// Where `node` starts: a 1-based line and a 0-based column, as [`IrSpan`]
/// states every position.
pub(super) fn span_of(node: Node<'_>) -> IrSpan {
    let start = node.start_position();
    IrSpan {
        line: start.row + 1,
        column: start.column,
    }
}

/// The lines `node` covers, its first and last included.
pub(super) fn lines_of(node: Node<'_>) -> usize {
    node.end_position().row - node.start_position().row + 1
}

/// Every child of `node`, its keywords and punctuation included.
///
/// One cursor steps through them. A lookup by index counts from the first
/// child, and a run of comments would cost its length squared.
pub(super) fn children<'tree>(node: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    let mut cursor = node.walk();
    let mut at_child = cursor.goto_first_child();
    std::iter::from_fn(move || {
        let child = at_child.then(|| cursor.node());
        at_child = at_child && cursor.goto_next_sibling();
        child
    })
}

/// The one item of `items`, if it holds exactly one.
#[cfg(any(
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir",
    feature = "script-ir"
))]
pub(super) fn sole<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    match (items.next(), items.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// The named children of `node` that are code rather than comments.
pub(super) fn code_children<'tree>(node: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    children(node).filter(|child| child.is_named() && !COMMENT_KINDS.contains(&child.kind()))
}

/// The one code child of `node`, if it has exactly one.
#[cfg(any(
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir",
    feature = "script-ir"
))]
pub(super) fn sole_child(node: Node<'_>) -> Option<Node<'_>> {
    sole(code_children(node))
}

/// `node` with any parentheses around it taken off.
#[cfg(any(
    feature = "go-ir",
    feature = "kotlin-ir",
    feature = "python-ir",
    feature = "script-ir"
))]
pub(super) fn unparenthesized(node: Node<'_>) -> Node<'_> {
    let mut inner = node;
    while inner.kind() == "parenthesized_expression" {
        let Some(held) = code_children(inner).next() else {
            break;
        };
        inner = held;
    }
    inner
}
