//! Control flow: what adds a nesting level, how deep each construct sits, and
//! which branch encloses it.
//!
//! A node's [`Place`] follows from its holder's, so the rule is stated once,
//! here, as what a holder contributes to what sits in it:
//!
//! - an `if`, `switch`, `while`, `do`, or `try` adds a level to all of itself;
//! - a `for` or `for…in` adds one to its body alone, as a Rust `for` adds none
//!   to its iterator;
//! - an `else if` link adds none, because its chain's leading `if` already
//!   did, and a link is recorded at its leading `if`'s depth;
//! - a function adds none, as a Rust closure adds none.

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::{code_children, span_of};

use super::facts::{ScriptBranch, ScriptControlFlow, ScriptControlKind};

/// Where a node stands in the control flow around it. An `else if` link stands
/// where its chain's leading `if` does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Place<'tree> {
    /// The levels the constructs around it add.
    levels: usize,
    /// The nearest `if` or `switch` around it.
    branch: Option<ScriptBranch>,
    /// Whether it is the `if` of an `else if`.
    link: bool,
    /// What it adds to what it holds.
    adds: Adds<'tree>,
}

/// Which of a node's children sit a level deeper than the node.
#[derive(Debug, Clone, Copy)]
enum Adds<'tree> {
    Nothing,
    Whole,
    /// A loop's body alone. It is looked up once, where the loop is entered: a
    /// lookup reads every child, so one for each child would cost their square.
    Body(Option<Node<'tree>>),
}

impl<'tree> Adds<'tree> {
    /// An `else if` link stands at its leading `if`'s place, so the level it adds
    /// is the one the whole chain adds.
    fn of(node: Node<'tree>) -> Self {
        match control_kind(node) {
            Some(ScriptControlKind::For | ScriptControlKind::ForIn) => {
                Self::Body(node.child_by_field_name("body"))
            }
            Some(_) => Self::Whole,
            None => Self::Nothing,
        }
    }

    fn reaches(self, child: Node<'tree>) -> bool {
        match self {
            Self::Nothing => false,
            Self::Whole => true,
            Self::Body(body) => body == Some(child),
        }
    }
}

impl<'tree> Place<'tree> {
    /// The place of `node` in `holder`, whose own holder stands at `owner`.
    pub(super) fn of(
        node: Node<'tree>,
        holder: Option<(Node<'tree>, Self)>,
        owner: Option<Self>,
    ) -> Self {
        let adds = Adds::of(node);
        let Some((around, place)) = holder else {
            return Self {
                levels: 0,
                branch: None,
                link: false,
                adds,
            };
        };
        // Only an `if` holds an `else` clause.
        let leads =
            owner.filter(|_| node.kind() == "if_statement" && around.kind() == "else_clause");
        if let Some(head) = leads {
            // Both are an `if`, so the link adds what its leading `if` does.
            return Self { link: true, ..head };
        }
        Self {
            levels: place.levels + usize::from(place.adds.reaches(node)),
            branch: match around.kind() {
                "if_statement" => Some(ScriptBranch::If),
                "switch_statement" => Some(ScriptBranch::Switch),
                _ => place.branch,
            },
            link: false,
            adds,
        }
    }
}

/// The control-flow fact `node` states at `place`, if it is a construct that
/// nests. `containing_fn` is the function around it.
pub(super) fn control_flow(
    node: Node<'_>,
    place: Place<'_>,
    containing_fn: Option<usize>,
) -> Option<ScriptControlFlow> {
    let kind = control_kind(node)?;
    let is_if = kind == ScriptControlKind::If;
    Some(ScriptControlFlow {
        kind,
        span: span_of(node),
        depth: 1 + place.levels,
        parent_branch: place.branch,
        chain_len: (is_if && !place.link).then(|| chain_len(node)).flatten(),
        else_span: is_if.then(|| else_clause(node)).flatten().map(span_of),
        containing_fn,
    })
}

/// The construct `node` is, if it nests.
fn control_kind(node: Node<'_>) -> Option<ScriptControlKind> {
    match node.kind() {
        "if_statement" => Some(ScriptControlKind::If),
        "switch_statement" => Some(ScriptControlKind::Switch),
        "for_statement" => Some(ScriptControlKind::For),
        "for_in_statement" => Some(ScriptControlKind::ForIn),
        "while_statement" => Some(ScriptControlKind::While),
        "do_statement" => Some(ScriptControlKind::DoWhile),
        "try_statement" => Some(ScriptControlKind::Try),
        _ => None,
    }
}

/// The `else` clause of an `if`.
fn else_clause(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("alternative")
        .filter(|alternative| alternative.kind() == "else_clause")
}

/// The statement an `else` clause holds.
fn else_body(clause: Node<'_>) -> Option<Node<'_>> {
    code_children(clause).next()
}

/// The branches of the chain `head` leads, when it has an `else`: the `if`,
/// each `else if`, and the final `else`.
fn chain_len(head: Node<'_>) -> Option<usize> {
    let mut clause = else_clause(head)?;
    let mut branches = 1;
    loop {
        branches += 1;
        let next = else_body(clause)
            .filter(|body| body.kind() == "if_statement")
            .and_then(else_clause);
        match next {
            Some(following) => clause = following,
            None => return Some(branches),
        }
    }
}
