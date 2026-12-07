//! Nesting depth, nested conditionals, and `else` chains in Rust source.

use crate::common::{default_config, permissive_config};
use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;

pub(crate) fn test_nested_if_detection() {
    let source = include_str!("../fixtures/nested_if.rs");
    let violations = analyze("nested_if.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, ViolationType::NestedIf);
    assert_eq!(violations[0].line, 3);
}

pub(crate) fn test_if_in_match_detection() {
    let source = include_str!("../fixtures/if_in_match.rs");
    let violations = analyze("if_in_match.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, ViolationType::IfInMatch);
    assert_eq!(violations[0].line, 4);
}

pub(crate) fn test_nested_match_detection() {
    let source = include_str!("../fixtures/nested_match.rs");
    let violations = analyze("nested_match.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, ViolationType::NestedMatch);
    assert_eq!(violations[0].line, 4);
}

pub(crate) fn test_deep_nesting_detection() {
    let source = include_str!("../fixtures/deep_nesting.rs");
    let violations = analyze("deep_nesting.rs", source, &default_config(), None)
        .unwrap()
        .violations;

    let max_depth_violations: Vec<_> = violations
        .iter()
        .filter(|v| v.violation_type == ViolationType::MaxDepth)
        .collect();

    assert!(!max_depth_violations.is_empty());
}

pub(crate) fn test_else_chain_detection() {
    let source = include_str!("../fixtures/else_chain.rs");
    let violations = analyze("else_chain.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    let else_chain_violations: Vec<_> = violations
        .iter()
        .filter(|v| v.violation_type == ViolationType::ElseChain)
        .collect();

    assert_eq!(else_chain_violations.len(), 1);
}

pub(crate) fn test_clean_code_no_violations() {
    let source = include_str!("../fixtures/clean.rs");
    let violations = analyze("clean.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(violations.is_empty());
}

pub(crate) fn test_disabled_checks() {
    let source = include_str!("../fixtures/nested_if.rs");
    let config = CheckConfig {
        check_nested_if: false,
        ..permissive_config()
    };
    let violations = analyze("nested_if.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| v.violation_type != ViolationType::NestedIf)
    );
}

pub(crate) fn test_custom_max_depth() {
    let source = include_str!("../fixtures/deep_nesting.rs");
    let violations = analyze("deep_nesting.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| v.violation_type != ViolationType::MaxDepth)
    );
}
