//! What holds the node under visit, carried down the walk.
//!
//! Every question a fact asks about a node's ancestors is answered from here,
//! one entry a level. Asking the node costs its depth, because tree-sitter's
//! parent lookup walks down from the root, so a source that nests would cost
//! its length squared.

use pedant_syntax::tree_sitter::Node;

use super::nesting::Place;

/// One open node, and what it stands in.
struct Level<'tree> {
    node: Node<'tree>,
    place: Place<'tree>,
    /// The index of the callable it is or is in.
    callable: Option<usize>,
}

/// The node under visit, last, and every node that holds it.
pub(super) struct Around<'tree> {
    open: Vec<Level<'tree>>,
}

impl<'tree> Around<'tree> {
    /// The surroundings of a walk that starts below `root`.
    pub(super) fn new(root: Node<'tree>) -> Self {
        Self {
            open: vec![Level {
                node: root,
                place: Place::outermost(root),
                callable: None,
            }],
        }
    }

    /// Leave every node at `depth` or deeper, and stand at `node`, which is
    /// callable number `callable` if it is one.
    pub(super) fn enter(&mut self, node: Node<'tree>, depth: usize, callable: Option<usize>) {
        self.open.truncate(depth);
        let owner = self.above(2).map(|owner| owner.place);
        let level = match self.open.last() {
            Some(holder) => Level {
                node,
                place: Place::within(node, (holder.node, holder.place), owner),
                callable: callable.or(holder.callable),
            },
            None => Level {
                node,
                place: Place::outermost(node),
                callable,
            },
        };
        self.open.push(level);
    }

    /// The level `up` from the end, counted from 1.
    fn above(&self, up: usize) -> Option<&Level<'tree>> {
        self.open
            .len()
            .checked_sub(up)
            .and_then(|index| self.open.get(index))
    }

    /// The node that holds the one under visit.
    pub(super) fn holder(&self) -> Option<Node<'tree>> {
        self.above(2).map(|holder| holder.node)
    }

    /// Where the node under visit stands in the control flow.
    pub(super) fn place(&self) -> Option<Place<'tree>> {
        self.above(1).map(|level| level.place)
    }

    /// The index of the callable around the node under visit.
    pub(super) fn callable(&self) -> Option<usize> {
        self.above(1).and_then(|level| level.callable)
    }
}
