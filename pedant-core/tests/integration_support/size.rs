//! Parameter counts, body and file length, module roots, and method counts.

use crate::common::permissive_config;
use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze;
use pedant_core::violation::{Severity, ViolationType};
use std::sync::Arc;

pub(crate) fn test_high_param_count_detected() {
    let source = include_str!("../fixtures/high_param_count.rs");
    let config = CheckConfig {
        check_high_param_count: true,
        max_params: 5,
        ..permissive_config()
    };
    let violations = analyze("high_param_count.rs", source, &config, None)
        .unwrap()
        .violations;

    let hpc_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::HighParamCount))
        .collect();
    assert_eq!(hpc_violations.len(), 1);
    assert_eq!(hpc_violations[0].line, 1);
}

pub(crate) fn test_high_param_count_below_threshold() {
    let source = include_str!("../fixtures/high_param_count.rs");
    let config = CheckConfig {
        check_high_param_count: true,
        max_params: 6,
        ..permissive_config()
    };
    let violations = analyze("high_param_count.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::HighParamCount))
    );
}

pub(crate) fn test_high_param_count_excludes_self() {
    let source = include_str!("../fixtures/high_param_count.rs");
    let config = CheckConfig {
        check_high_param_count: true,
        max_params: 5,
        ..permissive_config()
    };
    let violations = analyze("high_param_count.rs", source, &config, None)
        .unwrap()
        .violations;

    // method_with_self has &self + 5 params, self excluded so count is 5 = threshold, no violation
    let hpc_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::HighParamCount))
        .collect();
    assert_eq!(hpc_violations.len(), 1);
    // Only many_params should be flagged, not method_with_self
    assert!(hpc_violations[0].message.contains("many_params"));
}

pub(crate) fn test_high_param_count_disabled_by_default() {
    let source = include_str!("../fixtures/high_param_count.rs");
    let violations = analyze("high_param_count.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::HighParamCount))
    );
}

pub(crate) fn test_long_function_body_detected() {
    let source = include_str!("../fixtures/long_function_body.rs");
    let config = CheckConfig {
        check_long_function_body: true,
        max_function_body_lines: 10,
        ..permissive_config()
    };
    let violations = analyze("long_function_body.rs", source, &config, None)
        .unwrap()
        .violations;

    let lfb: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::LongFunctionBody))
        .collect();
    // long_body spans 14 lines (braces inclusive); short_body spans 4.
    assert_eq!(lfb.len(), 1);
    assert_eq!(lfb[0].line, 3);
    assert!(lfb[0].message.contains("long_body"));
    assert!(lfb[0].message.contains("14 lines"));
}

pub(crate) fn test_long_function_body_at_threshold_is_clean() {
    let source = include_str!("../fixtures/long_function_body.rs");
    // 14 == ceiling, and the check fires only when strictly greater.
    let config = CheckConfig {
        check_long_function_body: true,
        max_function_body_lines: 14,
        ..permissive_config()
    };
    let violations = analyze("long_function_body.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::LongFunctionBody))
    );
}

pub(crate) fn test_long_function_body_disabled_by_default() {
    let source = include_str!("../fixtures/long_function_body.rs");
    let config = CheckConfig {
        max_function_body_lines: 1,
        ..permissive_config()
    };
    let violations = analyze("long_function_body.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::LongFunctionBody))
    );
}

fn module_root_config() -> CheckConfig {
    CheckConfig {
        check_module_root_definitions: true,
        ..permissive_config()
    }
}

pub(crate) fn test_module_root_definitions_detected() {
    let source = include_str!("../fixtures/module_root_definitions.rs");
    let violations = analyze("src/lib.rs", source, &module_root_config(), None)
        .unwrap()
        .violations;

    let mrd: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ModuleRootDefinitions))
        .collect();
    // struct, enum, union, trait, impl, and one free fn — associated methods excluded.
    assert_eq!(mrd.len(), 6);
    assert!(mrd.iter().all(|v| !v.message.contains("do_it")));
    for needle in [
        "struct Local",
        "enum Kind",
        "union Bytes",
        "trait Doer",
        "impl Local",
        "fn helper",
    ] {
        assert!(
            mrd.iter().any(|v| v.message.contains(needle)),
            "missing finding for {needle}"
        );
    }
}

pub(crate) fn test_module_root_definitions_clean_root() {
    let source = include_str!("../fixtures/module_root_clean.rs");
    let violations = analyze("src/lib.rs", source, &module_root_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::ModuleRootDefinitions))
    );
}

pub(crate) fn test_module_root_definitions_ignores_non_root_files() {
    let source = include_str!("../fixtures/module_root_definitions.rs");
    let violations = analyze("src/widgets.rs", source, &module_root_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::ModuleRootDefinitions))
    );
}

pub(crate) fn test_module_root_definitions_disabled_by_default() {
    let source = include_str!("../fixtures/module_root_definitions.rs");
    let violations = analyze("src/lib.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::ModuleRootDefinitions))
    );
}

pub(crate) fn test_module_root_definitions_honors_custom_root_list() {
    let source = include_str!("../fixtures/module_root_definitions.rs");
    let config = CheckConfig {
        check_module_root_definitions: true,
        module_root_files: [Arc::from("prelude.rs")].into(),
        ..permissive_config()
    };
    // Default roots no longer match, but the configured `prelude.rs` does.
    assert!(
        analyze("src/lib.rs", source, &config, None)
            .unwrap()
            .violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::ModuleRootDefinitions))
    );
    let hits = analyze("src/prelude.rs", source, &config, None)
        .unwrap()
        .violations
        .into_iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ModuleRootDefinitions))
        .count();
    assert_eq!(hits, 6);
}

/// Build a source string of exactly `n` lines that parses as valid Rust.
fn source_with_lines(n: usize) -> String {
    (0..n)
        .map(|i| format!("const N{i}: usize = {i};\n"))
        .collect()
}

fn large_file_config(warn: usize, deny: usize) -> CheckConfig {
    CheckConfig {
        check_large_source_file: true,
        source_file_warn_lines: warn,
        source_file_deny_lines: deny,
        ..permissive_config()
    }
}

fn large_source_findings(
    source: &str,
    config: &CheckConfig,
) -> Vec<pedant_core::violation::Violation> {
    analyze("big.rs", source, config, None)
        .unwrap()
        .violations
        .into_iter()
        .filter(|v| matches!(v.violation_type, ViolationType::LargeSourceFile))
        .collect()
}

pub(crate) fn test_large_source_file_deny_tier() {
    let source = source_with_lines(30);
    let hits = large_source_findings(&source, &large_file_config(10, 20));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Deny);
    assert_eq!(hits[0].line, 1);
    assert!(hits[0].message.contains("30 lines"));
    assert!(hits[0].message.contains("denial"));
}

pub(crate) fn test_large_source_file_warn_tier() {
    let source = source_with_lines(15);
    let hits = large_source_findings(&source, &large_file_config(10, 20));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Warn);
    assert!(hits[0].message.contains("warning"));
}

pub(crate) fn test_large_source_file_below_warn_is_clean() {
    let source = source_with_lines(5);
    assert!(large_source_findings(&source, &large_file_config(10, 20)).is_empty());
}

pub(crate) fn test_large_source_file_deny_takes_precedence_over_warn() {
    // 30 lines is above both, but denial wins even when warn > deny is misconfigured.
    let source = source_with_lines(30);
    let hits = large_source_findings(&source, &large_file_config(25, 10));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Deny);
}

pub(crate) fn test_large_source_file_zero_threshold_disables_tier() {
    // deny=0 disables the denial tier; only the warn tier can fire.
    let source = source_with_lines(30);
    let hits = large_source_findings(&source, &large_file_config(10, 0));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Warn);
}

pub(crate) fn test_large_source_file_disabled_by_default() {
    let source = source_with_lines(30);
    assert!(large_source_findings(&source, &permissive_config()).is_empty());
}

fn high_method_findings(config: &CheckConfig) -> Vec<pedant_core::violation::Violation> {
    let source = include_str!("../fixtures/high_method_count.rs");
    analyze("engine.rs", source, config, None)
        .unwrap()
        .violations
        .into_iter()
        .filter(|v| matches!(v.violation_type, ViolationType::HighMethodCount { .. }))
        .collect()
}

pub(crate) fn test_high_method_count_flags_god_object_excluding_forwarders() {
    let config = CheckConfig {
        check_high_method_count: true,
        max_methods: 5,
        ..permissive_config()
    };
    let hits = high_method_findings(&config);
    // Engine: 6 substantive methods across two inherent impls (a,b,c,d,e,f).
    // Its 2 forwarders and 1 trait-impl method are excluded; Facade stays clean.
    assert_eq!(hits.len(), 1);
    assert!(hits[0].message.contains("Engine"));
    assert!(hits[0].message.contains("6 inherent methods"));
}

pub(crate) fn test_high_method_count_counts_forwarders_when_configured() {
    let config = CheckConfig {
        check_high_method_count: true,
        count_forwarders: true,
        max_methods: 5,
        ..permissive_config()
    };
    let hits = high_method_findings(&config);
    // Now Engine (8) and Facade (9) both exceed the ceiling.
    assert_eq!(hits.len(), 2);
    assert!(hits.iter().any(|v| v.message.contains("`Engine`")));
    assert!(hits.iter().any(|v| v.message.contains("`Facade`")));
}

pub(crate) fn test_high_method_count_below_threshold_is_clean() {
    let config = CheckConfig {
        check_high_method_count: true,
        max_methods: 10,
        ..permissive_config()
    };
    assert!(high_method_findings(&config).is_empty());
}

pub(crate) fn test_high_method_count_disabled_by_default() {
    assert!(high_method_findings(&permissive_config()).is_empty());
}
