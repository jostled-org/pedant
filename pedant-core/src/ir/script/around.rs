//! What holds the node under visit, carried down the walk.
//!
//! Every question a fact asks about a node's ancestors is answered from here,
//! one entry a level. Asking the node costs its depth, because tree-sitter's
//! parent lookup walks down from the root, so a source that nests would cost
//! its length squared, or cubed where the climb itself asks again.

use std::collections::BTreeSet;

use pedant_syntax::tree_sitter::Node;

use super::nesting::Place;
use super::runes::names_bound_in;
use super::syntax::is_function;

/// One open node, and what it stands in.
struct Level<'tree, 's> {
    node: Node<'tree>,
    /// The nearest node around it that is not a pair of parentheses.
    outside: Option<Node<'tree>>,
    place: Place<'tree>,
    /// The number of the function it is or is in.
    function: Option<usize>,
    /// The `catch` clause that what it holds runs in, if no function lies
    /// between.
    handler: Option<Node<'tree>>,
    /// The names it binds inside itself that nothing around it binds.
    names: Vec<&'s str>,
}

/// The node under visit, last, and every node that holds it.
pub(super) struct Around<'tree, 's> {
    source: &'s [u8],
    open: Vec<Level<'tree, 's>>,
    /// Every name an open node binds. The outermost to bind one holds it.
    bound: BTreeSet<&'s str>,
}

impl<'tree, 's> Around<'tree, 's> {
    /// The surroundings of a walk that starts below `root`.
    pub(super) fn new(root: Node<'tree>, source: &'s [u8]) -> Self {
        let mut around = Self {
            source,
            open: Vec::new(),
            bound: BTreeSet::new(),
        };
        around.enter(root, 0, None);
        around
    }

    /// Leave every node at `depth` or deeper, and stand at `node`, which is
    /// function number `function` if it is one.
    pub(super) fn enter(&mut self, node: Node<'tree>, depth: usize, function: Option<usize>) {
        while self.open.len() > depth {
            self.leave();
        }
        let holder = self.open.last();
        let outside = holder.and_then(|holder| match holder.node.kind() {
            "parenthesized_expression" => holder.outside,
            _ => Some(holder.node),
        });
        let handler = match node.kind() {
            "catch_clause" => Some(node),
            _ if is_function(node) => None,
            _ => holder.and_then(|holder| holder.handler),
        };
        let function = function.or_else(|| holder.and_then(|holder| holder.function));
        let place = Place::of(
            node,
            holder.map(|holder| (holder.node, holder.place)),
            self.above(2).map(|owner| owner.place),
        );
        let mut names = names_bound_in(node, self.source);
        names.retain(|name| self.bound.insert(name));
        self.open.push(Level {
            node,
            outside,
            place,
            function,
            handler,
            names,
        });
    }

    fn leave(&mut self) {
        for name in self.open.pop().into_iter().flat_map(|left| left.names) {
            self.bound.remove(name);
        }
    }

    /// The level `up` from the end, counted from 1.
    fn above(&self, up: usize) -> Option<&Level<'tree, 's>> {
        self.open
            .len()
            .checked_sub(up)
            .and_then(|index| self.open.get(index))
    }

    /// The node that holds the next one to enter, at `depth`.
    pub(super) fn above_next(&self, depth: usize) -> Option<Node<'tree>> {
        depth
            .checked_sub(1)
            .and_then(|index| self.open.get(index))
            .map(|holder| holder.node)
    }

    /// The nearest node around the one under visit that is not a pair of
    /// parentheses.
    pub(super) fn outside_parentheses(&self) -> Option<Node<'tree>> {
        self.open.last().and_then(|level| level.outside)
    }

    /// Where the node under visit stands in the control flow.
    pub(super) fn place(&self) -> Option<Place<'tree>> {
        self.open.last().map(|level| level.place)
    }

    /// The number of the function around the node under visit.
    pub(super) fn function(&self) -> Option<usize> {
        self.open.last().and_then(|level| level.function)
    }

    /// The `catch` clause that what the node under visit holds runs in, if no
    /// function lies between.
    pub(super) fn handler(&self) -> Option<Node<'tree>> {
        self.open.last().and_then(|level| level.handler)
    }

    /// Whether an open node binds `name`: a function its parameters, a block
    /// its declarations, a loop or a `catch` its variable.
    pub(super) fn binds(&self, name: &str) -> bool {
        self.bound.contains(name)
    }
}
