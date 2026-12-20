//! Control flow: what adds a nesting level, how deep each construct sits, and
//! which branch encloses it.
//!
//! A node's [`Place`] follows from its holder's, so the rule is stated once,
//! here, as what a holder contributes to what sits in it:
//!
//! - an `if`, `when`, `while`, `do`, or `try` adds a level to all of itself;
//! - a `for` adds one to its body alone, as a Rust `for` adds none to its
//!   iterator;
//! - an `else if` link adds none, because its chain's leading `if` already
//!   did, and a link is recorded at its leading `if`'s depth;
//! - a function, a lambda, and an object literal add none, as a Rust closure
//!   adds none.

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::{children, span_of};
use crate::ir::{BranchContext, ControlFlowFact, ControlFlowKind, ElseInfo};

use super::syntax::code_children;

/// Where a node stands in the control flow around it. An `else if` link stands
/// where its chain's leading `if` does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Place<'tree> {
    /// The levels the constructs around it add.
    levels: usize,
    /// The loops around it.
    loops: usize,
    /// The nearest `if` or `when` around it.
    branch: Option<BranchContext>,
    /// Whether it is the `if` of an `else if`.
    link: bool,
    /// The construct it is, if it is one that nests.
    construct: Option<Construct<'tree>>,
}

/// A construct that adds a level, with the parts its children are judged by.
///
/// Each part is looked up once, where the construct is entered: a lookup reads
/// every child, so one for each child would cost their square.
#[derive(Debug, Clone, Copy)]
enum Construct<'tree> {
    If(Option<Else<'tree>>),
    When,
    /// Only its body is inside it.
    For(Option<Node<'tree>>),
    /// `while` and `do…while`.
    While,
    Try,
}

/// The `else` of an `if`.
#[derive(Debug, Clone, Copy)]
struct Else<'tree> {
    keyword: Node<'tree>,
    /// What it runs. An `else` with an empty statement runs nothing.
    body: Option<Node<'tree>>,
}

impl<'tree> Else<'tree> {
    fn of(branch: Node<'tree>) -> Option<Self> {
        let mut rest = children(branch);
        let keyword = rest.find(|child| child.kind() == "else")?;
        let body = rest.find(|child| child.kind() == "control_structure_body");
        Some(Self { keyword, body })
    }

    /// The `if` that continues the chain, when no brace stands between.
    fn link(self) -> Option<Node<'tree>> {
        code_children(self.body?)
            .next()
            .filter(|statement| statement.kind() == "if_expression")
    }
}

impl<'tree> Construct<'tree> {
    fn of(node: Node<'tree>) -> Option<Self> {
        match node.kind() {
            "if_expression" => Some(Self::If(Else::of(node))),
            "when_expression" => Some(Self::When),
            "for_statement" => Some(Self::For(
                children(node).find(|child| child.kind() == "control_structure_body"),
            )),
            "while_statement" | "do_while_statement" => Some(Self::While),
            "try_expression" => Some(Self::Try),
            _ => None,
        }
    }

    fn kind(self) -> ControlFlowKind {
        match self {
            Self::If(_) => ControlFlowKind::If,
            Self::When => ControlFlowKind::Match,
            Self::For(_) => ControlFlowKind::ForLoop,
            Self::While => ControlFlowKind::WhileLoop,
            Self::Try => ControlFlowKind::Try,
        }
    }

    /// Whether `child` sits a level deeper than this.
    fn reaches(self, child: Node<'tree>) -> bool {
        match self {
            Self::For(body) => body == Some(child),
            Self::If(_) | Self::When | Self::While | Self::Try => true,
        }
    }

    fn is_loop(self) -> bool {
        matches!(self, Self::For(_) | Self::While)
    }

    /// The branch this makes of what it holds, if it is one.
    fn branch(self) -> Option<BranchContext> {
        match self {
            Self::If(_) => Some(BranchContext::If),
            Self::When => Some(BranchContext::Match),
            Self::For(_) | Self::While | Self::Try => None,
        }
    }

    /// Whether `body` is what this construct's `else` runs.
    fn runs_otherwise(self, body: Node<'tree>) -> bool {
        matches!(self, Self::If(Some(otherwise)) if otherwise.body == Some(body))
    }
}

impl<'tree> Place<'tree> {
    /// The place of the node nothing holds.
    pub(super) fn outermost(node: Node<'tree>) -> Self {
        Self {
            levels: 0,
            loops: 0,
            branch: None,
            link: false,
            construct: Construct::of(node),
        }
    }

    /// The place of `node` in `holder`, whose own holder stands at `owner`.
    pub(super) fn within(
        node: Node<'tree>,
        (holder, place): (Node<'tree>, Self),
        owner: Option<Self>,
    ) -> Self {
        let construct = Construct::of(node);
        let head = owner.filter(|owner| {
            matches!(construct, Some(Construct::If(_)))
                && owner
                    .construct
                    .is_some_and(|construct| construct.runs_otherwise(holder))
        });
        if let Some(head) = head {
            return Self {
                link: true,
                construct,
                ..head
            };
        }
        let deeper = place.construct.filter(|construct| construct.reaches(node));
        Self {
            levels: place.levels + usize::from(deeper.is_some()),
            loops: place.loops + usize::from(deeper.is_some_and(Construct::is_loop)),
            branch: deeper.and_then(Construct::branch).or(place.branch),
            link: false,
            construct,
        }
    }
}

/// The control-flow fact `node` states at `place`, if it is a construct that
/// nests. `containing_fn` is the callable around it.
pub(super) fn control_flow(
    node: Node<'_>,
    place: Place<'_>,
    containing_fn: Option<usize>,
) -> Option<ControlFlowFact> {
    let construct = place.construct?;
    let else_info = match construct {
        Construct::If(Some(otherwise)) => Some(ElseInfo {
            chain_len: (!place.link).then(|| chain_len(otherwise)),
            span: Some(span_of(otherwise.keyword)),
        }),
        _ => None,
    };
    Some(ControlFlowFact {
        kind: construct.kind(),
        span: span_of(node),
        depth: 1 + place.levels,
        loop_depth: place.loops,
        parent_branch: place.branch,
        else_info,
        containing_fn,
    })
}

/// The branches of the chain whose leading `if` has `first` as its `else`: the
/// `if` itself, and one for each `else`, whether it holds the next `if` or ends
/// the chain.
fn chain_len(first: Else<'_>) -> usize {
    let elses = std::iter::successors(Some(first), |otherwise| otherwise.link().and_then(Else::of));
    1 + elses.count()
}
