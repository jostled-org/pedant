//! A walk that gives each node the nodes that hold it.

use pedant_syntax::tree_sitter::{Node, walk_levels};

/// Visit every node below `root` with the nodes that hold it, outermost first.
///
/// A lookup of one node's parent walks down from the root, so the open nodes
/// are kept rather than asked for.
pub(crate) fn walk_held<'tree>(
    root: Node<'tree>,
    mut visit: impl FnMut(Node<'tree>, &[Node<'tree>]),
) {
    let mut holders = vec![root];
    walk_levels(root, |node, level| {
        holders.truncate(level);
        visit(node, &holders);
        holders.push(node);
    });
}
