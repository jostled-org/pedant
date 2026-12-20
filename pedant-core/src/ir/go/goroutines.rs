//! What each `go` statement runs.

use std::collections::BTreeSet;

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::{sole_child, span_of};

use super::facts::{GoSite, GoSiteKind};
use super::names::Names;

/// A `go` statement, and the first byte of the function it runs.
pub(super) struct Goroutine {
    site: GoSite,
    runs: usize,
}

impl Goroutine {
    /// The goroutine a `go` statement starts, if it runs a function that this
    /// file holds.
    pub(super) fn started(statement: Node<'_>, names: &Names<'_, '_>) -> Option<Self> {
        let call = sole_child(statement)?;
        let (runs, name) = match call.child_by_field_name("function")? {
            literal if literal.kind() == "func_literal" => {
                (literal.start_byte(), String::from("go func"))
            }
            _ => declared(call, names, statement.start_byte())?,
        };
        Some(Self {
            site: GoSite {
                kind: GoSiteKind::EndlessGoroutine,
                span: span_of(statement),
                detail: name.into_boxed_str(),
            },
            runs,
        })
    }

    /// The site of this goroutine, if the function it runs is one of `stuck`.
    pub(super) fn into_site(self, stuck: &BTreeSet<usize>) -> Option<GoSite> {
        stuck.contains(&self.runs).then_some(self.site)
    }
}

/// The first byte of the function or method `call` names, and how the statement
/// spells it.
fn declared(call: Node<'_>, names: &Names<'_, '_>, at: usize) -> Option<(usize, String)> {
    let called = names.call(call)?;
    let (declared, spelled) = match called.qualifier() {
        Some(value) => (
            names.method(value, called.name(), at)?,
            format!("go {value}.{}", called.name()),
        ),
        None => (
            names.member(called.name(), at)?,
            format!("go {}", called.name()),
        ),
    };
    Some((declared.span().start_byte(), spelled))
}
