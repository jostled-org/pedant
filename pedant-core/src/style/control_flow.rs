//! Depth, nested branches, `else` chains, and the `else` ban, for each language
//! whose control flow the Rust vocabulary states.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::{BranchContext, ControlFlowFact, ControlFlowKind};
use crate::violation::{Violation, ViolationType};

use super::common::emit_violation;

/// What each branch finding says, in the words of one language.
pub(in crate::style) struct BranchMessages {
    pub(in crate::style) nested_if: &'static str,
    /// What the checks of a match construct say. `None` for a language whose
    /// match arms take no condition: an `if` there has no other place.
    pub(in crate::style) matches: Option<MatchMessages>,
    /// What to use instead of a long `else` chain.
    pub(in crate::style) else_chain_advice: &'static str,
    pub(in crate::style) forbidden_else: &'static str,
}

/// What the checks of a match construct say.
pub(in crate::style) struct MatchMessages {
    pub(in crate::style) if_in_match: &'static str,
    pub(in crate::style) nested_match: &'static str,
    pub(in crate::style) match_in_if: &'static str,
}

pub(in crate::style) const RUST_BRANCH_MESSAGES: BranchMessages = BranchMessages {
    nested_if: "if nested inside if, consider combining conditions",
    matches: Some(MatchMessages {
        if_in_match: "if inside match arm, consider match guard",
        nested_match: "nested match expression, consider tuple matching",
        match_in_if: "match inside if, consider restructuring",
    }),
    else_chain_advice: "match",
    forbidden_else: "use match or early return instead of else",
};

/// The `max-depth` message for a construct of any language.
pub(in crate::style) fn depth_message(depth: usize, config: &CheckConfig) -> String {
    format!(
        "nesting depth {depth} exceeds limit of {}",
        config.max_depth
    )
}

pub(in crate::style) fn check_control_flow(
    control_flow: &[ControlFlowFact],
    messages: &BranchMessages,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    for cf in control_flow {
        if cf.kind != ControlFlowKind::Closure && cf.depth > config.max_depth {
            emit_violation(
                violations,
                fp,
                cf.span,
                ViolationType::MaxDepth,
                depth_message(cf.depth, config),
            );
        }
        if let Some((violation_type, message)) = nested_branch(cf, messages, config) {
            emit_violation(violations, fp, cf.span, violation_type, message);
        }
        check_else(cf, messages, config, fp, violations);
    }
}

/// The finding for a branch construct inside another, if its check is on.
fn nested_branch(
    cf: &ControlFlowFact,
    messages: &BranchMessages,
    config: &CheckConfig,
) -> Option<(ViolationType, &'static str)> {
    let (enabled, violation_type, message) = match (cf.kind, cf.parent_branch?) {
        (ControlFlowKind::If, BranchContext::If) => (
            config.check_nested_if,
            ViolationType::NestedIf,
            messages.nested_if,
        ),
        (ControlFlowKind::If, BranchContext::Match) => (
            config.check_if_in_match,
            ViolationType::IfInMatch,
            messages.matches.as_ref()?.if_in_match,
        ),
        (ControlFlowKind::Match, BranchContext::Match) => (
            config.check_nested_match,
            ViolationType::NestedMatch,
            messages.matches.as_ref()?.nested_match,
        ),
        (ControlFlowKind::Match, BranchContext::If) => (
            config.check_match_in_if,
            ViolationType::MatchInIf,
            messages.matches.as_ref()?.match_in_if,
        ),
        _ => return None,
    };
    enabled.then_some((violation_type, message))
}

/// A chain past the threshold, and each `else`.
fn check_else(
    cf: &ControlFlowFact,
    messages: &BranchMessages,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    let Some(else_info) = &cf.else_info else {
        return;
    };
    let long_chain = else_info
        .chain_len
        .filter(|&len| config.check_else_chain && len >= config.else_chain_threshold);
    if let Some(chain_len) = long_chain {
        emit_violation(
            violations,
            fp,
            cf.span,
            ViolationType::ElseChain,
            format!(
                "if/else chain has {chain_len} branches, consider {}",
                messages.else_chain_advice
            ),
        );
    }
    if let (true, Some(span)) = (config.forbid_else, else_info.span) {
        emit_violation(
            violations,
            fp,
            span,
            ViolationType::ForbiddenElse,
            messages.forbidden_else,
        );
    }
}
