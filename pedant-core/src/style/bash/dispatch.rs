//! The one entry that runs every Bash check.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::bash::BashFacts;
use crate::style::control_flow::{BranchMessages, check_control_flow};
use crate::style::extent::check_functions;
use crate::style::size::check_source_line_count;
use crate::violation::Violation;

use super::sites::check_sites;

/// A `case` takes no guard, so an `if` in one has no other place: the match
/// family stays quiet.
const BRANCH_MESSAGES: BranchMessages = BranchMessages {
    nested_if: "if nested inside if, consider combining conditions",
    matches: None,
    else_chain_advice: "`case` or an early return",
    forbidden_else: "use case or early return instead of else",
};

/// Run every enabled Bash check over one source's facts. The violations come
/// back in source order.
///
/// The facts are consumed: a violation owns the names it reports, and taking
/// them from the facts spares a copy of each.
pub fn check_bash(file_path: &Arc<str>, facts: BashFacts, config: &CheckConfig) -> Vec<Violation> {
    let mut found = Vec::new();
    check_control_flow(
        &facts.control_flow,
        &BRANCH_MESSAGES,
        config,
        file_path,
        &mut found,
    );
    check_functions(
        &facts.callables,
        "read named options with `getopts` instead",
        config,
        file_path,
        &mut found,
    );
    check_sites(
        &facts.sites,
        facts.sets_errexit,
        config,
        file_path,
        &mut found,
    );
    check_source_line_count(facts.line_count, config, file_path, &mut found);
    found.sort_by_key(|violation| (violation.line, violation.column));
    found
}
