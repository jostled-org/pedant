//! The one entry that runs every Python check.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::python::PythonFacts;
use crate::style::control_flow::{BranchMessages, MatchMessages, check_control_flow};
use crate::style::extent::{check_functions, check_types};
use crate::style::size::check_source_line_count;
use crate::violation::Violation;

use super::sites::check_sites;

const BRANCH_MESSAGES: BranchMessages = BranchMessages {
    nested_if: "if nested inside if, consider combining conditions",
    matches: Some(MatchMessages {
        if_in_match: "if inside case, consider a guard condition",
        nested_match: "nested match statement, consider one match on a tuple",
        match_in_if: "match inside if, consider restructuring",
    }),
    else_chain_advice: "`match` or a lookup `dict`",
    forbidden_else: "use match or early return instead of else",
};

/// Run every enabled Python check over one source's facts. The violations come
/// back in source order.
///
/// The facts are consumed: a violation owns the names it reports, and taking
/// them from the facts spares a copy of each.
pub fn check_python(
    file_path: &Arc<str>,
    facts: PythonFacts,
    config: &CheckConfig,
) -> Vec<Violation> {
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
        "group them into a dataclass or keyword-only parameters",
        config,
        file_path,
        &mut found,
    );
    check_sites(&facts.sites, config, file_path, &mut found);
    check_source_line_count(facts.line_count, config, file_path, &mut found);
    check_types(facts.classes, "classes", config, file_path, &mut found);
    found.sort_by_key(|violation| (violation.line, violation.column));
    found
}
