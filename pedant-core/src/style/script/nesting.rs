//! Depth, nested `if`, `else` chains, and the `else` ban, judged as the Rust
//! checks of the same codes judge them.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::script::{ScriptBranch, ScriptControlFlow, ScriptControlKind};
use crate::style::common::emit_violation;
use crate::style::control_flow::depth_message;
use crate::violation::{Violation, ViolationType};

pub(super) fn check_nesting(
    control_flow: &[ScriptControlFlow],
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    for flow in control_flow {
        if flow.depth > config.max_depth {
            emit_violation(
                violations,
                fp,
                flow.span,
                ViolationType::MaxDepth,
                depth_message(flow.depth, config),
            );
        }
        if flow.kind == ScriptControlKind::If {
            check_if(flow, config, fp, violations);
        }
    }
}

/// An `if` nested in an `if`, a chain past the threshold, and each `else`.
fn check_if(
    flow: &ScriptControlFlow,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    if config.check_nested_if && flow.parent_branch == Some(ScriptBranch::If) {
        emit_violation(
            violations,
            fp,
            flow.span,
            ViolationType::NestedIf,
            "if nested inside if, consider combining conditions",
        );
    }
    let long_chain = flow
        .chain_len
        .filter(|&len| config.check_else_chain && len >= config.else_chain_threshold);
    if let Some(len) = long_chain {
        emit_violation(
            violations,
            fp,
            flow.span,
            ViolationType::ElseChain,
            format!("if/else chain has {len} branches, consider a switch or a lookup object"),
        );
    }
    if let (true, Some(else_span)) = (config.forbid_else, flow.else_span) {
        emit_violation(
            violations,
            fp,
            else_span,
            ViolationType::ForbiddenElse,
            "use an early return instead of else",
        );
    }
}
