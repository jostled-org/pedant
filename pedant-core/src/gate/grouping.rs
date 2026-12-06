//! The one owner of how a whole analysis is split before capability rules run.
//!
//! A capability-combination rule asks whether one program does two things. Two
//! findings belong to one program only when they share a language and an
//! execution context: a Rust macro and a Rust build script are compiled and run
//! apart, and an npm install hook is neither of them. Every caller that judges
//! a mixed analysis (the CLI gate and the MCP index) goes through
//! [`evaluate_capability_gate`], so no caller can merge groups the others keep
//! apart.

use pedant_types::{CapabilityFinding, ExecutionContext, Language};

use crate::check_config::GateConfig;
use crate::ir::DataFlowFact;

use super::capability::GateInputSummary;
use super::catalog::{CAPABILITY_RULES, resolve_severity};
use super::verdict::GateVerdict;

/// Which findings capability-combination rules may read together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateScope {
    /// One group per language and execution context. The default.
    PerLanguage,
    /// One group per execution context, across every language.
    ///
    /// Merging languages is an explicit opt-in. Execution contexts stay apart
    /// in this scope too: an install hook and the runtime it installs are two
    /// programs whatever languages they are written in.
    CrossLanguage,
}

/// One set of findings the rules read together.
///
/// `language` is `None` only in [`GateScope::CrossLanguage`], where every
/// language shares the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GateGroup {
    language: Option<Language>,
    context: ExecutionContext,
}

impl GateGroup {
    /// The group data flows are judged in: Rust at runtime.
    ///
    /// Only the Rust semantic tier produces flows, and the spec keeps data-flow
    /// rules language-local, so this group exists whenever flows do, whether or
    /// not any capability finding opened it.
    fn data_flow(scope: GateScope) -> Self {
        Self::scoped(scope, Language::Rust, ExecutionContext::Runtime)
    }

    /// The group one finding is judged in.
    fn of(finding: &CapabilityFinding, scope: GateScope) -> Self {
        Self::scoped(scope, stated_language(finding), stated_context(finding))
    }

    fn scoped(scope: GateScope, language: Language, context: ExecutionContext) -> Self {
        let language = match scope {
            GateScope::PerLanguage => Some(language),
            GateScope::CrossLanguage => None,
        };
        Self { language, context }
    }
}

/// The language a finding was written in.
///
/// `pedant-core` builds every Rust finding with no language tag, and every
/// other producer states its language, so an untagged finding is Rust.
fn stated_language(finding: &CapabilityFinding) -> Language {
    match finding.language {
        Some(language) => language,
        None => Language::Rust,
    }
}

/// The execution context a finding runs in.
///
/// A finding with no stated context is ordinary program code: Rust library
/// and binary sources, and every non-hook source file.
fn stated_context(finding: &CapabilityFinding) -> ExecutionContext {
    match finding.execution_context {
        Some(context) => context,
        None => ExecutionContext::Runtime,
    }
}

/// Judge a whole analysis: group it by `scope`, then fire each enabled rule
/// once if any group satisfies it.
///
/// Verdicts come back in catalog order, one per rule. Capability verdicts carry
/// no evidence, so two groups firing one rule state the same verdict, and the
/// gate reports it once.
pub fn evaluate_capability_gate(
    findings: &[CapabilityFinding],
    flows: &[DataFlowFact],
    config: &GateConfig,
    scope: GateScope,
) -> Box<[GateVerdict]> {
    if !config.enabled {
        return Box::new([]);
    }
    let summaries = grouped_summaries(findings, flows, scope);
    CAPABILITY_RULES
        .iter()
        .filter_map(|rule| {
            let severity = resolve_severity(rule.name, rule.default_severity, &config.overrides)?;
            let fired = summaries.iter().any(|summary| (rule.predicate)(summary));
            fired.then(|| rule.verdict(severity, None))
        })
        .collect()
}

/// One summary per group, the data-flow group always first.
fn grouped_summaries(
    findings: &[CapabilityFinding],
    flows: &[DataFlowFact],
    scope: GateScope,
) -> Box<[GateInputSummary]> {
    let flow_group = GateGroup::data_flow(scope);
    let mut groups = vec![flow_group];
    for finding in findings {
        let group = GateGroup::of(finding, scope);
        if !groups.contains(&group) {
            groups.push(group);
        }
    }
    groups
        .into_iter()
        .map(|group| {
            let members = findings
                .iter()
                .filter(|finding| GateGroup::of(finding, scope) == group);
            let group_flows = match group == flow_group {
                true => flows,
                false => &[],
            };
            GateInputSummary::build(members, group_flows)
        })
        .collect()
}
