//! The stack of open contexts one walk carries, and of the nodes it is inside.
//!
//! Its own owner rather than two locals inside the walk, so the walk holds one
//! insertion site — the fact one — and this bookkeeping cannot be mistaken for
//! retaining a fact.

use crate::go::context::FactContext;
use crate::tree_sitter::Node;

/// One open context and the node that opened it.
struct Frame {
    node: usize,
    context: FactContext,
}

/// Every context the walk currently stands inside.
pub(super) struct Frames<'tree> {
    /// What an empty stack reads as: the file scope the walk opened before it
    /// entered its first node.
    base: FactContext,
    open: Vec<Frame>,
    /// The nodes that hold the one under visit, outermost first: one a level,
    /// and the walk checks its depth before it enters a level.
    held: Vec<Node<'tree>>,
}

impl<'tree> Frames<'tree> {
    /// A stack holding nothing, based on the file scope `file` names.
    ///
    /// The index is handed in rather than written down. Zero was true only
    /// while nothing could be retained ahead of the file scope, and a fact
    /// recognized at `source_file` would have shifted it to one — silently
    /// rescoping every fact in the file to whatever landed at zero instead.
    pub(super) fn new(file: u32) -> Self {
        Self {
            base: FactContext::at_file(file),
            open: Vec::new(),
            held: Vec::new(),
        }
    }

    /// The context the walk is standing in.
    pub(super) fn context(&self) -> FactContext {
        self.open
            .last()
            .map(|frame| frame.context)
            .unwrap_or(self.base)
    }

    /// The node that holds the one under visit.
    ///
    /// Read here rather than asked of the node, because a parent lookup walks
    /// down from the root and a source may nest as deep as it is long.
    pub(super) fn holder(&self) -> Option<Node<'tree>> {
        self.held.last().copied()
    }

    /// Stand inside `node`, and open `next` for its children unless it changes
    /// nothing.
    ///
    /// A frame per real change rather than one per node, so the stack stays as
    /// deep as the nesting that matters rather than as deep as the tree.
    pub(super) fn open(&mut self, node: Node<'tree>, context: FactContext, next: FactContext) {
        self.held.push(node);
        if next == context {
            return;
        }
        self.open.push(Frame {
            node: node.id(),
            context: next,
        });
    }

    /// Leave `node`, and close the context it opened, if it opened one.
    pub(super) fn close(&mut self, node: Node<'_>) {
        self.held.pop();
        let opened = self
            .open
            .last()
            .is_some_and(|frame| frame.node == node.id());
        if opened {
            self.open.pop();
        }
    }
}
