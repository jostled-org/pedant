//! Control flow: what adds a nesting level, how deep each construct sits, and
//! which branch encloses it, for each language that states the Rust IR's own
//! [`ControlFlowFact`].
//!
//! A node's [`Place`] follows from its holder's, so the rule is stated once,
//! here, as what a holder contributes to what sits in it:
//!
//! - a branch, a `while`, or a `try` adds a level to all of itself;
//! - a `for` adds one to its body alone, as a Rust `for` adds none to its
//!   iterator;
//! - an `else if` link adds none, because its chain's leading `if` already
//!   did, and a link is recorded at its leading `if`'s depth;
//! - whatever only holds code, such as a function or a lambda, adds none, as a
//!   Rust closure adds none.
//!
//! Each language states which of its nodes are constructs, as [`Constructs`].

use pedant_syntax::tree_sitter::Node;

#[cfg(any(feature = "bash-ir", feature = "python-ir"))]
use super::tree::children;
use super::tree::span_of;
use super::{BranchContext, ControlFlowFact, ControlFlowKind, ElseInfo};

/// The construct a node of one language is, if it is one that nests.
pub(super) type Constructs = for<'tree> fn(Node<'tree>) -> Option<Construct<'tree>>;

/// A construct that adds a level, with the parts its children are judged by.
///
/// Each part is looked up once, where the construct is entered: a lookup reads
/// every child, so one for each child would cost their square.
#[derive(Debug, Clone, Copy)]
pub(super) enum Construct<'tree> {
    If {
        /// Whether it is an `elif` clause, which its chain's leading `if`
        /// holds directly.
        clause: bool,
        /// What follows its own branch.
        otherwise: Option<Else<'tree>>,
    },
    /// All of it is inside: a match, a `try`, or a loop with its condition.
    Whole(ControlFlowKind),
    /// Only its body is inside: a loop over a range or an iterator.
    Body(ControlFlowKind, Option<Node<'tree>>),
}

/// What follows the first branch of an `if`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Else<'tree> {
    /// The `else` keyword. A chain of clauses that ends in an `elif` has none.
    pub(super) keyword: Option<Node<'tree>>,
    /// The `if` that continues the chain, for a grammar that states a link as
    /// an `if` in an `else`.
    pub(super) link: Option<Node<'tree>>,
    /// The branches this `if` holds after its first: one `else`, or each
    /// `elif` clause and the `else`.
    pub(super) branches: usize,
}

impl<'tree> Construct<'tree> {
    fn kind(self) -> ControlFlowKind {
        match self {
            Self::If { .. } => ControlFlowKind::If,
            Self::Whole(kind) | Self::Body(kind, _) => kind,
        }
    }

    /// Whether `child` sits a level deeper than this.
    fn reaches(self, child: Node<'tree>) -> bool {
        match self {
            Self::Body(_, body) => body == Some(child),
            Self::If { .. } | Self::Whole(_) => true,
        }
    }

    fn is_loop(self) -> bool {
        matches!(
            self.kind(),
            ControlFlowKind::ForLoop | ControlFlowKind::WhileLoop | ControlFlowKind::Loop
        )
    }

    /// The branch this makes of what it holds, if it is one.
    fn branch(self) -> Option<BranchContext> {
        match self.kind() {
            ControlFlowKind::If => Some(BranchContext::If),
            ControlFlowKind::Match => Some(BranchContext::Match),
            _ => None,
        }
    }

    /// Whether `node` is the `if` that continues this construct's chain.
    fn continues_at(self, node: Node<'tree>) -> bool {
        matches!(self, Self::If { otherwise: Some(otherwise), .. } if otherwise.link == Some(node))
    }
}

/// Where a node stands in the control flow around it. An `else if` link stands
/// where its chain's leading `if` does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Place<'tree> {
    /// The levels the constructs around it add.
    levels: usize,
    /// The loops around it.
    loops: usize,
    /// The nearest branch around it.
    branch: Option<BranchContext>,
    /// Whether it is a link of a chain, and not its leading `if`.
    link: bool,
    /// The construct it is, if it is one that nests.
    construct: Option<Construct<'tree>>,
}

impl<'tree> Place<'tree> {
    /// The place of a node nothing holds.
    pub(super) fn outermost(construct: Option<Construct<'tree>>) -> Self {
        Self {
            levels: 0,
            loops: 0,
            branch: None,
            link: false,
            construct,
        }
    }

    /// The place of `node`, whose holder stands at `holder` and whose holder's
    /// own holder stands at `owner`.
    pub(super) fn within(
        node: Node<'tree>,
        construct: Option<Construct<'tree>>,
        holder: Self,
        owner: Option<Self>,
    ) -> Self {
        let head = match construct {
            Some(Construct::If { clause: true, .. }) => Some(holder),
            Some(Construct::If { clause: false, .. }) => [Some(holder), owner]
                .into_iter()
                .flatten()
                .find(|place| place.construct.is_some_and(|head| head.continues_at(node))),
            _ => None,
        };
        if let Some(head) = head {
            return Self {
                link: true,
                construct,
                ..head
            };
        }
        let deeper = holder.construct.filter(|construct| construct.reaches(node));
        Self {
            levels: holder.levels + usize::from(deeper.is_some()),
            loops: holder.loops + usize::from(deeper.is_some_and(Construct::is_loop)),
            branch: deeper.and_then(Construct::branch).or(holder.branch),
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
    constructs: Constructs,
) -> Option<ControlFlowFact> {
    let construct = place.construct?;
    let else_info = match construct {
        Construct::If {
            otherwise: Some(otherwise),
            ..
        } => Some(ElseInfo {
            chain_len: (!place.link).then(|| chain_len(otherwise, constructs)),
            span: otherwise.keyword.map(span_of),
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

/// The branches of the chain whose leading `if` has `first` after it: the `if`
/// itself, and one for each `else`, whether it holds the next `if` or ends the
/// chain.
fn chain_len(first: Else<'_>, constructs: Constructs) -> usize {
    let after = std::iter::successors(Some(first), |otherwise| {
        match constructs(otherwise.link?)? {
            Construct::If { otherwise, .. } => otherwise,
            _ => None,
        }
    });
    1 + after.map(|otherwise| otherwise.branches).sum::<usize>()
}

/// What follows the first branch of an `if` whose `elif` and `else` clauses
/// are its own children, as in Python and Bash.
#[cfg(any(feature = "bash-ir", feature = "python-ir"))]
pub(super) fn clauses(branch: Node<'_>) -> Option<Else<'_>> {
    let mut keyword = None;
    let mut branches = 0;
    for clause in children(branch) {
        match clause.kind() {
            "elif_clause" => branches += 1,
            "else_clause" => {
                branches += 1;
                keyword = children(clause).next();
            }
            _ => {}
        }
    }
    (branches > 0).then_some(Else {
        keyword,
        link: None,
        branches,
    })
}
