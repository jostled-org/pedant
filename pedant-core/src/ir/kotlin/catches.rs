//! What each `catch` clause does with what it catches.

use std::collections::BTreeSet;
use std::iter::successors;

use pedant_syntax::tree_sitter::{Node, node_text};

use super::facts::{CatchClause, CaughtType};
use super::found::Found;
use super::syntax::{child_of_kind, text_of_kind};
use super::values::LEVELS_SEARCHED;

/// One `catch` clause met on the walk.
struct Clause<'s> {
    /// Where its site is.
    site: usize,
    /// Its own name for what it caught.
    name: Option<&'s str>,
    /// Each name that carries what it caught, its own included.
    carriers: BTreeSet<&'s str>,
    /// The clause around it, in the same function.
    outer: Option<usize>,
    throws: bool,
    ensures_active: bool,
}

/// Every `catch` clause met so far, in source order.
#[derive(Default)]
pub(super) struct Catches<'s> {
    clauses: Vec<Clause<'s>>,
}

impl<'s> Catches<'s> {
    /// Add the clause `node`, whose site will be number `site`, and give its
    /// own number.
    pub(super) fn open(
        &mut self,
        node: Node<'_>,
        site: usize,
        outer: Option<usize>,
        source: &'s [u8],
    ) -> usize {
        let name = text_of_kind(node, "simple_identifier", source);
        self.clauses.push(Clause {
            site,
            name,
            carriers: name.into_iter().collect(),
            outer,
            throws: false,
            ensures_active: false,
        });
        self.clauses.len() - 1
    }

    /// Each clause whose exception `name` carries where it stands in clause
    /// number `inner`, from that one outward. A clause that calls its own
    /// exception `name` hides the clauses around it.
    pub(super) fn carried(&self, inner: Option<usize>, name: &str) -> impl Iterator<Item = usize> {
        successors(inner, move |number| {
            self.clauses
                .get(*number)
                .filter(|clause| clause.name != Some(name))?
                .outer
        })
        .take(LEVELS_SEARCHED)
        .filter(move |number| {
            let clause = self.clauses.get(*number);
            clause.is_some_and(|clause| clause.carriers.contains(name))
        })
    }

    /// From here on, `names` carry what clause number `clause` caught.
    pub(super) fn carry(&mut self, clause: usize, names: &[&'s str]) {
        if let Some(clause) = self.clauses.get_mut(clause) {
            clause.carriers.extend(names);
        }
    }

    /// The body of `clause` holds a `throw`.
    pub(super) fn throws(&mut self, clause: Option<usize>) {
        if let Some(clause) = clause.and_then(|clause| self.clauses.get_mut(clause)) {
            clause.throws = true;
        }
    }

    /// The body of `clause` calls `ensureActive`.
    pub(super) fn ensures_active(&mut self, clause: Option<usize>) {
        if let Some(clause) = clause.and_then(|clause| self.clauses.get_mut(clause)) {
            clause.ensures_active = true;
        }
    }

    /// Write what each clause does into its site. What an inner clause holds,
    /// the clauses around it hold too. An inner one always comes later, so one
    /// pass from the last reaches every clause after all it holds.
    pub(super) fn settle(&mut self, found: &mut Found) {
        while let Some(clause) = self.clauses.pop() {
            if clause.throws {
                self.throws(clause.outer);
            }
            if clause.ensures_active {
                self.ensures_active(clause.outer);
            }
            found.settle_clause(clause.site, clause.throws, clause.ensures_active);
        }
    }
}

/// What the clause `node` states by itself, and the type it names.
pub(super) fn clause<'s>(
    node: Node<'_>,
    in_suspend: bool,
    after_cancellation: bool,
    source: &'s [u8],
) -> Option<(CatchClause, &'s str)> {
    let named = node_text(child_of_kind(node, "user_type")?, source);
    let stated = CatchClause {
        caught: caught_type(named),
        in_suspend,
        after_cancellation,
        is_empty: child_of_kind(node, "statements").is_none(),
        throws: false,
        ensures_active: false,
    };
    Some((stated, named))
}

fn caught_type(named: &str) -> CaughtType {
    let (package, name) = named.rsplit_once('.').unwrap_or(("", named));
    match (package, name) {
        (_, "CancellationException") => CaughtType::Cancellation,
        ("" | "kotlin" | "java.lang", "Exception" | "Throwable" | "RuntimeException") => {
            CaughtType::Everything
        }
        ("" | "kotlin" | "java.lang", "IllegalStateException") => CaughtType::IllegalState,
        _ => CaughtType::Other,
    }
}
