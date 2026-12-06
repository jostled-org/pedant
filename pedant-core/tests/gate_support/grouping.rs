//! The (language, execution context) groups a whole analysis is judged in.
//!
//! `evaluate_capability_gate` is the one owner of this split, read by the CLI
//! gate and the MCP index alike. Each row states which findings may meet in
//! one rule, and a positive row beside each negative proves the rule can fire
//! at all.

use std::collections::BTreeMap;

use pedant_core::check_config::{GateConfig, GateRuleOverride};
use pedant_core::gate::{GateScope, evaluate_capability_gate};
use pedant_core::ir::{DataFlowFact, DataFlowKind};
use pedant_types::{Capability, CapabilityFinding, ExecutionContext, Language};

use crate::fixture::{finding, flow_fact, kind_fact, rule_names};

/// A finding with the stated language and execution context.
fn finding_in(
    capability: Capability,
    language: Option<Language>,
    context: Option<ExecutionContext>,
) -> CapabilityFinding {
    CapabilityFinding {
        language,
        execution_context: context,
        ..finding(capability, false)
    }
}

/// A Rust runtime finding, built the way `pedant-core` builds it: no tags.
fn rust_runtime(capability: Capability) -> CapabilityFinding {
    finding_in(capability, None, None)
}

/// The rules one grouped evaluation fired, in order.
fn fired(
    findings: &[CapabilityFinding],
    flows: &[DataFlowFact],
    scope: GateScope,
) -> Vec<&'static str> {
    rule_names(&evaluate_capability_gate(
        findings,
        flows,
        &GateConfig::default(),
        scope,
    ))
}

/// A Rust macro beside an npm install hook that spawns a process.
fn macro_beside_npm_hook() -> [CapabilityFinding; 2] {
    [
        rust_runtime(Capability::ProcMacro),
        finding_in(
            Capability::ProcessExec,
            Some(Language::JavaScript),
            Some(ExecutionContext::InstallHook),
        ),
    ]
}

/// Findings of one language and one context meet in one rule.
pub(crate) fn one_group_combines_its_findings() {
    let findings = [
        rust_runtime(Capability::ProcMacro),
        rust_runtime(Capability::ProcessExec),
    ];
    let rules = fired(&findings, &[], GateScope::PerLanguage);
    assert!(
        rules.contains(&"proc-macro-exec"),
        "a macro that spawns is one program, got {rules:?}"
    );
}

/// An untagged finding is Rust and an untagged context is runtime, so the
/// tagged and untagged spellings of one group are one group.
pub(crate) fn untagged_findings_are_rust_runtime() {
    let findings = [
        rust_runtime(Capability::ProcMacro),
        finding_in(
            Capability::ProcessExec,
            Some(Language::Rust),
            Some(ExecutionContext::Runtime),
        ),
    ];
    let rules = fired(&findings, &[], GateScope::PerLanguage);
    assert!(
        rules.contains(&"proc-macro-exec"),
        "None and Some(Rust), None and Some(Runtime), name one group, got {rules:?}"
    );
}

/// A build hook of the same language is judged apart from runtime code, and
/// its own build-hook rules still fire.
pub(crate) fn same_language_build_hook_is_its_own_group() {
    let findings = [
        rust_runtime(Capability::ProcMacro),
        finding(Capability::ProcessExec, true),
    ];
    for scope in [GateScope::PerLanguage, GateScope::CrossLanguage] {
        let rules = fired(&findings, &[], scope);
        assert!(
            rules.contains(&"build-script-exec"),
            "{scope:?}: the build script is still judged, got {rules:?}"
        );
        assert!(
            !rules.contains(&"proc-macro-exec"),
            "{scope:?}: a build script's process is not the macro's, got {rules:?}"
        );
    }
}

/// An install hook of another language never joins Rust runtime rules, even
/// when `--cross-language` merges the languages.
pub(crate) fn install_hook_stays_out_of_runtime_rules_in_every_scope() {
    let findings = macro_beside_npm_hook();
    for scope in [GateScope::PerLanguage, GateScope::CrossLanguage] {
        let rules = fired(&findings, &[], scope);
        assert!(
            !rules.contains(&"proc-macro-exec"),
            "{scope:?}: an install hook is not the macro, got {rules:?}"
        );
    }
}

/// Cross-language scope merges two runtime languages; per-language does not.
pub(crate) fn cross_language_merges_runtime_languages_only() {
    let findings = [
        rust_runtime(Capability::EnvAccess),
        finding_in(Capability::Network, Some(Language::Python), None),
    ];
    let per_language = fired(&findings, &[], GateScope::PerLanguage);
    assert!(
        !per_language.contains(&"env-access-network"),
        "two languages are two programs by default, got {per_language:?}"
    );
    let merged = fired(&findings, &[], GateScope::CrossLanguage);
    assert!(
        merged.contains(&"env-access-network"),
        "--cross-language reads both runtime languages together, got {merged:?}"
    );
}

/// Data flows reach the Rust runtime group in every scope, with no finding in
/// it, beside other groups, or with no finding at all.
pub(crate) fn flows_reach_the_rust_runtime_group() {
    let flows = [
        kind_fact(DataFlowKind::DeadStore, "dead store"),
        flow_fact(Capability::Network, Capability::ProcessExec),
    ];
    let inputs: [&[CapabilityFinding]; 3] = [
        &[],
        &[finding_in(
            Capability::Network,
            Some(Language::Python),
            None,
        )],
        &macro_beside_npm_hook(),
    ];
    for findings in inputs {
        for scope in [GateScope::PerLanguage, GateScope::CrossLanguage] {
            let rules = fired(findings, &flows, scope);
            assert!(
                rules.contains(&"dead-store") && rules.contains(&"network-to-exec"),
                "{scope:?} over {} findings: every flow is judged, got {rules:?}",
                findings.len()
            );
        }
    }
}

/// Two groups that fire one rule state it once: capability verdicts carry no
/// group, so a second copy would say nothing new.
pub(crate) fn a_rule_fired_by_two_groups_is_reported_once() {
    let findings = [
        rust_runtime(Capability::EnvAccess),
        rust_runtime(Capability::Network),
        finding_in(Capability::EnvAccess, Some(Language::Python), None),
        finding_in(Capability::Network, Some(Language::Python), None),
    ];
    let rules = fired(&findings, &[], GateScope::PerLanguage);
    let count = rules
        .iter()
        .filter(|rule| **rule == "env-access-network")
        .count();
    assert_eq!(count, 1, "one verdict per rule, got {rules:?}");
}

/// The grouped evaluation honours the same configuration as the summary one:
/// a disabled gate fires nothing, and a disabled rule never fires.
pub(crate) fn grouped_evaluation_honours_configuration() {
    let findings = [
        rust_runtime(Capability::ProcMacro),
        rust_runtime(Capability::ProcessExec),
    ];
    let disabled = GateConfig {
        enabled: false,
        ..GateConfig::default()
    };
    let verdicts = evaluate_capability_gate(&findings, &[], &disabled, GateScope::PerLanguage);
    assert!(
        verdicts.is_empty(),
        "a disabled gate fires nothing, got {:?}",
        rule_names(&verdicts)
    );

    let overrides = BTreeMap::from([(Box::from("proc-macro-exec"), GateRuleOverride::Disabled)]);
    let rule_off = GateConfig {
        overrides,
        ..GateConfig::default()
    };
    let verdicts = evaluate_capability_gate(&findings, &[], &rule_off, GateScope::PerLanguage);
    assert!(
        !rule_names(&verdicts).contains(&"proc-macro-exec"),
        "a disabled rule never fires, got {:?}",
        rule_names(&verdicts)
    );
}
