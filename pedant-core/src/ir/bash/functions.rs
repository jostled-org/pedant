//! Functions, and the numbered parameters each one reads.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{lines_of, span_of};

use super::facts::BashCallable;

/// Every function of one file, found as the walk meets them.
pub(super) struct Functions<'s> {
    source: &'s [u8],
    found: Vec<BashCallable>,
}

impl<'s> Functions<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            found: Vec::new(),
        }
    }

    /// Take in `node`, and give its number if it is a function.
    pub(super) fn visit(&mut self, node: Node<'_>) -> Option<usize> {
        if node.kind() != "function_definition" {
            return None;
        }
        let name = node
            .child_by_field_name("name")
            .map_or("", |name| node_text(name, self.source));
        self.found.push(BashCallable {
            name: Box::from(name),
            span: span_of(node),
            param_count: 0,
            states_result: false,
            body_line_count: node.child_by_field_name("body").map_or(0, lines_of),
        });
        self.found.len().checked_sub(1)
    }

    /// Take in that function number `function` reads parameter `number`.
    pub(super) fn reads(&mut self, function: Option<usize>, number: usize) {
        if let Some(read) = function.and_then(|function| self.found.get_mut(function)) {
            read.param_count = read.param_count.max(number);
        }
    }

    pub(super) fn into_facts(self) -> Box<[BashCallable]> {
        self.found.into_boxed_slice()
    }
}
