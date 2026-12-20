//! Which functions hold a loop that nothing leaves.
//!
//! Each open loop remembers how far out some statement in it goes. A statement
//! tells only the innermost one, and a loop that closes tells the one around
//! it, so no statement costs the depth it stands at.

use std::collections::BTreeSet;

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::children;

/// A function, or a construct that a `break` can leave.
struct Open<'s> {
    /// How deep in the tree it stands.
    depth: usize,
    /// The place, in the stack, of the function it is or is in.
    function: usize,
    /// The byte it starts at, for a function.
    start: Option<usize>,
    /// Its label, for a construct that has one.
    label: Option<&'s str>,
    /// Whether it is a `for` that no condition ends.
    endless: bool,
    /// The outermost place, in the stack, that a statement in it leaves.
    left: usize,
    /// Whether it holds a loop that nothing leaves.
    stuck: bool,
}

/// The functions and loops around the node under visit.
pub(super) struct Loops<'s> {
    source: &'s [u8],
    open: Vec<Open<'s>>,
    /// The first byte of each function that holds a loop nothing leaves.
    stuck: BTreeSet<usize>,
}

impl<'s> Loops<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            open: Vec::new(),
            stuck: BTreeSet::new(),
        }
    }

    /// Take in `node`, at `depth` under `holder`. `ends` says whether it is a
    /// call that ends the goroutine.
    pub(super) fn visit(
        &mut self,
        node: Node<'_>,
        depth: usize,
        holder: Option<Node<'_>>,
        ends: bool,
    ) {
        self.close(depth);
        match node.kind() {
            "function_declaration" | "method_declaration" | "func_literal" => {
                self.open_function(node, depth);
            }
            "for_statement" => self.open_construct(depth, holder, !is_bounded(node)),
            "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
                self.open_construct(depth, holder, false);
            }
            "break_statement" => self.leave(self.broken(node)),
            "return_statement" | "goto_statement" => self.leave(self.function()),
            _ if ends => self.leave(self.function()),
            _ => {}
        }
    }

    /// The first byte of each function that holds a loop nothing leaves.
    pub(super) fn into_stuck(mut self) -> BTreeSet<usize> {
        self.close(0);
        self.stuck
    }

    fn open_function(&mut self, node: Node<'_>, depth: usize) {
        self.open.push(Open {
            depth,
            function: self.open.len(),
            start: Some(node.start_byte()),
            label: None,
            endless: false,
            left: usize::MAX,
            stuck: false,
        });
    }

    fn open_construct(&mut self, depth: usize, holder: Option<Node<'_>>, endless: bool) {
        let label = holder
            .filter(|holder| holder.kind() == "labeled_statement")
            .and_then(|holder| holder.child_by_field_name("label"))
            .map(|label| node_text(label, self.source));
        self.open.push(Open {
            depth,
            function: self.function(),
            start: None,
            label,
            endless,
            left: usize::MAX,
            stuck: false,
        });
    }

    /// The place of the function around the node under visit.
    fn function(&self) -> usize {
        self.open.last().map_or(0, |open| open.function)
    }

    /// The place that a `break` leaves.
    fn broken(&self, node: Node<'_>) -> usize {
        let innermost = self.open.len().saturating_sub(1);
        let Some(label) = children(node).find(|child| child.kind() == "label_name") else {
            return innermost;
        };
        let label = node_text(label, self.source);
        self.open
            .iter()
            .rposition(|open| open.label == Some(label))
            .unwrap_or(innermost)
    }

    fn leave(&mut self, place: usize) {
        if let Some(innermost) = self.open.last_mut() {
            innermost.left = innermost.left.min(place);
        }
    }

    /// Close every open function and loop at `depth` or deeper.
    fn close(&mut self, depth: usize) {
        while self.open.last().is_some_and(|open| open.depth >= depth) {
            let Some(closed) = self.open.pop() else {
                return;
            };
            let place = self.open.len();
            let stuck = closed.stuck || (closed.endless && closed.left > place);
            match closed.start {
                Some(start) if stuck => {
                    self.stuck.insert(start);
                }
                Some(_) => {}
                None => self.pass_on(closed.left, stuck),
            }
        }
    }

    /// Tell the construct around a closed one what it needs to know of it.
    fn pass_on(&mut self, left: usize, stuck: bool) {
        if let Some(holder) = self.open.last_mut() {
            holder.left = holder.left.min(left);
            holder.stuck |= stuck;
        }
    }
}

/// Whether a `for` has a condition or a range to end it.
fn is_bounded(node: Node<'_>) -> bool {
    children(node)
        .filter(|child| child.is_named())
        .any(|child| match child.kind() {
            "block" | "comment" => false,
            "for_clause" => child.child_by_field_name("condition").is_some(),
            _ => true,
        })
}
