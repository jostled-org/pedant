//! The one entry that runs every script check.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::script::ScriptFacts;
use crate::style::extent;
use crate::style::size::check_source_line_count;
use crate::violation::Violation;

use super::{nesting, sites, size};

/// Run every enabled script check over one source's facts. The violations
/// come back in source order.
///
/// The facts are consumed: a violation owns the names it reports, and taking
/// them from the facts spares a copy of each.
pub fn check_script(
    file_path: &Arc<str>,
    facts: ScriptFacts,
    config: &CheckConfig,
) -> Vec<Violation> {
    let mut violations = Vec::new();
    nesting::check_nesting(&facts.control_flow, config, file_path, &mut violations);
    sites::check_sites(&facts.sites, config, file_path, &mut violations);
    extent::check_functions(
        &facts.functions,
        size::PARAMETER_ADVICE,
        config,
        file_path,
        &mut violations,
    );
    check_source_line_count(facts.line_count, config, file_path, &mut violations);
    extent::check_types(facts.classes, "classes", config, file_path, &mut violations);
    violations.sort_by_key(|violation| (violation.line, violation.column));
    violations
}
