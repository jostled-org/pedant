//! What holds the node under visit, carried down the walk.
//!
//! Every question a fact asks about a node's ancestors is answered from here,
//! one entry a level. Asking the node costs its depth, because tree-sitter's
//! parent lookup walks down from the root, so a source that nests would cost
//! its length squared.

use pedant_syntax::tree_sitter::Node;

use super::ControlFlowFact;
use super::nesting::{self, Constructs, Place};

/// One open node, and what it stands in.
struct Level<'tree> {
    node: Node<'tree>,
    place: Place<'tree>,
    /// The index of the callable it is or is in.
    callable: Option<usize>,
}

/// The node under visit, last, and every node that holds it.
pub(super) struct Around<'tree> {
    constructs: Constructs,
    open: Vec<Level<'tree>>,
}

impl<'tree> Around<'tree> {
    /// The surroundings of a walk that starts below `root`, in the language
    /// whose constructs are `constructs`.
    pub(super) fn new(root: Node<'tree>, constructs: Constructs) -> Self {
        Self {
            constructs,
            open: vec![Level {
                node: root,
                place: Place::outermost(constructs(root)),
                callable: None,
            }],
        }
    }

    /// Leave every node at `depth` or deeper, and stand at `node`, which is
    /// callable number `callable` if it is one.
    pub(super) fn enter(&mut self, node: Node<'tree>, depth: usize, callable: Option<usize>) {
        self.open.truncate(depth);
        let construct = (self.constructs)(node);
        let owner = self.above(2).map(|owner| owner.place);
        let level = match self.open.last() {
            Some(holder) => Level {
                node,
                place: Place::within(node, construct, holder.place, owner),
                callable: callable.or(holder.callable),
            },
            None => Level {
                node,
                place: Place::outermost(construct),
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

    /// The node that holds a node at `depth`, whether or not that node is
    /// entered yet.
    #[cfg(any(feature = "go-ir", feature = "kotlin-ir", feature = "python-ir"))]
    pub(super) fn holder(&self, depth: usize) -> Option<Node<'tree>> {
        let holder = self.open.get(depth.checked_sub(1)?)?;
        Some(holder.node)
    }

    /// The control-flow fact the node under visit states, if it is a construct
    /// that nests.
    pub(super) fn control_flow(&self) -> Option<ControlFlowFact> {
        let level = self.above(1)?;
        nesting::control_flow(level.node, level.place, level.callable, self.constructs)
    }

    /// The index of the callable around the node under visit.
    #[cfg(any(feature = "bash-ir", feature = "kotlin-ir", feature = "python-ir"))]
    pub(super) fn callable(&self) -> Option<usize> {
        self.above(1).and_then(|level| level.callable)
    }
}
