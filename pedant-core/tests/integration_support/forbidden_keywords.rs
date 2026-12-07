//! The `else` and `unsafe` keyword bans.

use crate::common::permissive_config;
use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;

pub(crate) fn test_forbidden_else() {
    let source = include_str!("../fixtures/forbidden_keywords.rs");
    let config = CheckConfig {
        forbid_else: true,
        ..permissive_config()
    };
    let violations = analyze("forbidden_keywords.rs", source, &config, None)
        .unwrap()
        .violations;

    let else_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ForbiddenElse))
        .collect();
    assert_eq!(else_violations.len(), 1);
}

pub(crate) fn test_forbidden_unsafe() {
    let source = include_str!("../fixtures/forbidden_keywords.rs");
    let config = CheckConfig {
        forbid_unsafe: true,
        ..permissive_config()
    };
    let violations = analyze("forbidden_keywords.rs", source, &config, None)
        .unwrap()
        .violations;

    let unsafe_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ForbiddenUnsafe))
        .collect();
    assert_eq!(unsafe_violations.len(), 1);
}
