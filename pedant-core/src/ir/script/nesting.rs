//! Control flow: what adds a nesting level, how deep each construct sits, and
//! which branch encloses it.
//!
//! Depth is read from a construct's ancestors rather than carried through the
//! walk, so the rule is stated once, here, as what an ancestor contributes:
//!
//! - an `if`, `switch`, `while`, `do`, or `try` adds a level to all of itself;
//! - a `for` or `for…in` adds one to its body alone, as a Rust `for` adds none
//!   to its iterator;
//! - an `else if` link adds none, because its chain's leading `if` already
//!   did, and a link is recorded at its leading `if`'s depth;
//! - a function adds none, as a Rust closure adds none.

use pedant_syntax::tree_sitter::Node;

use super::facts::{ScriptBranch, ScriptControlFlow, ScriptControlKind};
use super::syntax::{code_children, span_of};

/// The control-flow fact `node` states, if it is a construct that nests.
pub(super) fn control_flow(node: Node<'_>) -> Option<ScriptControlFlow> {
    let kind = control_kind(node)?;
    let head = chain_head(node);
    let is_if = kind == ScriptControlKind::If;
    Some(ScriptControlFlow {
        kind,
        span: span_of(node),
        depth: 1 + enclosing_levels(head),
        parent_branch: enclosing_branch(head),
        chain_len: (is_if && head == node).then(|| chain_len(node)).flatten(),
        else_span: is_if.then(|| else_clause(node)).flatten().map(span_of),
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

/// Whether `node` is the `if` of an `else if`.
fn is_else_if_link(node: Node<'_>) -> bool {
    node.kind() == "if_statement"
        && node.parent().is_some_and(|clause| {
            clause.kind() == "else_clause"
                && clause
                    .parent()
                    .is_some_and(|owner| owner.kind() == "if_statement")
        })
}

/// The `if` that leads the chain `node` belongs to; `node` itself when it
/// is not an `else if` link.
fn chain_head(node: Node<'_>) -> Node<'_> {
    let mut head = node;
    while is_else_if_link(head) {
        match head.parent().and_then(|clause| clause.parent()) {
            Some(owner) => head = owner,
            None => return head,
        }
    }
    head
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

/// The levels `node`'s ancestors add.
fn enclosing_levels(node: Node<'_>) -> usize {
    let mut levels = 0;
    let mut child = node;
    while let Some(ancestor) = child.parent() {
        if adds_level(ancestor, child) {
            levels += 1;
        }
        child = ancestor;
    }
    levels
}

/// Whether `ancestor` adds a level to what sits in its `child`.
fn adds_level(ancestor: Node<'_>, child: Node<'_>) -> bool {
    match control_kind(ancestor) {
        Some(ScriptControlKind::For | ScriptControlKind::ForIn) => {
            ancestor.child_by_field_name("body") == Some(child)
        }
        Some(ScriptControlKind::If) => !is_else_if_link(ancestor),
        Some(_) => true,
        None => false,
    }
}

/// The nearest `if` or `switch` around `node`.
fn enclosing_branch(node: Node<'_>) -> Option<ScriptBranch> {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        match ancestor.kind() {
            "if_statement" => return Some(ScriptBranch::If),
            "switch_statement" => return Some(ScriptBranch::Switch),
            _ => current = ancestor.parent(),
        }
    }
    None
}
