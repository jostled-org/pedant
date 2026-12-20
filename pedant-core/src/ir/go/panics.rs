//! Calls of `panic` that end somebody else's program.

use pedant_syntax::go::{GoDeclarationFact, GoDeclarationKind, GoReferenceKind};
use pedant_syntax::tree_sitter::Node;

use super::names::Names;

/// Finds each `panic` a library's caller cannot expect.
pub(super) struct Panics {
    /// Where the file reads a recovered value, in source order.
    recovered: Box<[usize]>,
}

impl Panics {
    pub(super) fn new(names: &Names<'_, '_>) -> Self {
        Self {
            recovered: names.recovered(),
        }
    }

    /// Whether `node` calls the builtin `panic`.
    pub(super) fn is_panic(node: Node<'_>, names: &Names<'_, '_>) -> bool {
        names.call(node).is_some_and(|called| {
            called.kind() == GoReferenceKind::Call
                && called.name() == "panic"
                && names.is_predeclared("panic", node.start_byte())
        })
    }

    /// Whether the `panic` call `node` starts a panic, in a library, in a
    /// function whose name and place do not say that it may.
    pub(super) fn surprises_caller(&self, node: Node<'_>, names: &Names<'_, '_>) -> bool {
        let may_panic = names
            .call(node)
            .and_then(|called| names.holder(called))
            .is_some_and(says_it_panics);
        !may_panic && !names.in_main() && !self.passes_on(node)
    }

    /// Whether the call reads a value that `recover` gave.
    fn passes_on(&self, node: Node<'_>) -> bool {
        let first = self
            .recovered
            .partition_point(|read| *read < node.start_byte());
        self.recovered
            .get(first)
            .is_some_and(|read| *read < node.end_byte())
    }
}

fn says_it_panics(holder: &GoDeclarationFact<'_>) -> bool {
    let name = holder.name();
    match holder.kind() {
        GoDeclarationKind::Function => name == "init" || is_must(name),
        GoDeclarationKind::Method => is_must(name),
        _ => false,
    }
}

fn is_must(name: &str) -> bool {
    name.starts_with("Must") || name.starts_with("must")
}
