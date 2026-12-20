//! Depth-first traversal of a parsed tree, and node text reads.

use ::tree_sitter::TreeCursor;

use crate::tree_sitter::Node;

/// Extract UTF-8 text from a tree-sitter node.
///
/// `source` should be the same buffer [`parse`](super::parse) consumed to build
/// `node`'s tree. A node's byte range indexes that buffer, so a different one
/// answers with the wrong text.
///
/// Returns an empty string when the range falls outside `source` and when it is
/// not valid UTF-8. A caller that passes the parsed buffer and parsed a `&str`
/// reaches neither, and reads an unnamed node rather than an error either way.
pub fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    source
        .get(node.byte_range())
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or("")
}

/// The first node, in source order, that the parser inserted or could not
/// place, or `None` for a tree that parsed whole.
///
/// A node that holds an error says so through `has_error`, so the descent
/// follows that mark and never searches a clean subtree.
pub fn first_error(root: Node<'_>) -> Option<Node<'_>> {
    if !root.has_error() {
        return None;
    }
    let mut node = root;
    loop {
        if node.is_error() || node.is_missing() {
            return Some(node);
        }
        let mut cursor = node.walk();
        let next = node
            .children(&mut cursor)
            .find(|child| child.has_error() || child.is_missing());
        match next {
            Some(child) => node = child,
            None => return Some(node),
        }
    }
}

/// Walk all descendants of `root` depth-first and call `visitor` for each node.
pub fn walk_descendants(root: Node<'_>, mut visitor: impl FnMut(Node<'_>)) {
    walk_levels(root, |node, _| visitor(node));
}

/// [`walk_descendants`], with each node's level: a child of `root` is at 1.
///
/// A visitor that needs what holds a node keeps the open nodes itself, one a
/// level, because [`Node::parent`] walks down from the root at every call.
pub fn walk_levels<'tree>(root: Node<'tree>, mut visitor: impl FnMut(Node<'tree>, usize)) {
    let mut cursor = root.walk();
    let mut depth = 0_usize;
    let mut at_root = true;

    loop {
        let node = cursor.node();
        match at_root {
            true => at_root = false,
            false => visitor(node, depth),
        }

        if cursor.goto_first_child() {
            depth = depth.saturating_add(1);
            continue;
        }

        // This walk holds no context open, so the shared step is handed a
        // leaving step that does nothing.
        if !advance(&mut cursor, &mut depth, |_| {}) {
            return;
        }
    }
}

/// Move the cursor to the next node in depth-first order after a leaf.
///
/// The crate's one cursor ascent. Ascends through parents until a next sibling
/// is available, decrementing `depth` once per level climbed. Returns `false`
/// when the traversal has exhausted every node and returned to the root.
///
/// The depth counts levels rather than states a ceiling, so it is as wide as
/// the tree a cursor can hold. A ceiling is a `u32`, and the walks that check
/// one refuse a level that width cannot name — which is a comparison against
/// the ceiling, not a saturation of the counter feeding it.
///
/// Every node the ascent leaves is handed to `leaving`, opening with the one the
/// cursor rests on: a leaf is left before its parent, and the ancestor the next
/// sibling is found from is left too. A caller holding contexts open closes them
/// there rather than in a second copy of this loop beside it.
pub(crate) fn advance(
    cursor: &mut TreeCursor<'_>,
    depth: &mut usize,
    mut leaving: impl FnMut(Node<'_>),
) -> bool {
    loop {
        leaving(cursor.node());
        if cursor.goto_next_sibling() {
            return true;
        }
        if !cursor.goto_parent() {
            return false;
        }
        *depth = depth.saturating_sub(1);
    }
}
