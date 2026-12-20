//! The one entry that runs every Kotlin check.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::kotlin::{KotlinFacts, KotlinTypeGraph};
use crate::style::control_flow::{BranchMessages, MatchMessages, check_control_flow};
use crate::style::extent::{check_functions, check_types};
use crate::style::mixed_concerns::check_connections;
use crate::style::size::check_source_line_count;
use crate::violation::Violation;

use super::sites::check_sites;

const BRANCH_MESSAGES: BranchMessages = BranchMessages {
    nested_if: "if nested inside if, consider combining conditions",
    matches: Some(MatchMessages {
        if_in_match: "if inside when branch, consider a guard condition",
        nested_match: "nested when expression, consider one when over both subjects",
        match_in_if: "when inside if, consider restructuring",
    }),
    else_chain_advice: "`when`",
    forbidden_else: "use when or early return instead of else",
};

/// Run every enabled Kotlin check over one source's facts. The violations come
/// back in source order.
///
/// The facts are consumed: a violation owns the names it reports, and taking
/// them from the facts spares a copy of each.
pub fn check_kotlin(
    file_path: &Arc<str>,
    facts: KotlinFacts,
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
        "group them into a data class",
        config,
        file_path,
        &mut found,
    );
    check_sites(&facts.sites, config, file_path, &mut found);
    check_source_line_count(facts.line_count, config, file_path, &mut found);
    check_mixed_concerns(&facts.type_graph, config, file_path, &mut found);
    check_types(facts.types, "classes", config, file_path, &mut found);
    found.sort_by_key(|violation| (violation.line, violation.column));
    found
}

fn check_mixed_concerns(
    graph: &KotlinTypeGraph,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    if !config.check_mixed_concerns {
        return;
    }
    let defined: BTreeSet<&str> = graph.names.iter().map(AsRef::as_ref).collect();
    let edges = graph
        .edges
        .iter()
        .filter_map(|&(from, to)| Some((&**graph.names.get(from)?, &**graph.names.get(to)?)));
    check_connections(&defined, edges, fp, violations);
}
