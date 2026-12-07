//! Configured bans on attributes, types, calls, and macros.

use crate::common::permissive_config;
use pedant_core::check_config::{CheckConfig, PatternCheck};
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;
use std::sync::Arc;

pub(crate) fn test_forbidden_attribute_detection() {
    let source = include_str!("../fixtures/forbidden_attr.rs");
    let config = CheckConfig {
        forbid_attributes: PatternCheck {
            enabled: true,
            patterns: vec![
                Arc::from("allow(dead_code)"),
                Arc::from("allow(unused*)"),
                Arc::from("allow(clippy::*)"),
            ]
            .into(),
        },
        ..permissive_config()
    };
    let violations = analyze("forbidden_attr.rs", source, &config, None)
        .unwrap()
        .violations;

    assert_eq!(violations.len(), 3);
    assert!(
        violations
            .iter()
            .all(|v| matches!(v.violation_type, ViolationType::ForbiddenAttribute { .. }))
    );
}

pub(crate) fn test_forbidden_attribute_disabled() {
    let source = include_str!("../fixtures/forbidden_attr.rs");
    let config = CheckConfig {
        forbid_attributes: PatternCheck {
            enabled: false,
            patterns: vec![Arc::from("allow(dead_code)")].into(),
        },
        ..permissive_config()
    };
    let violations = analyze("forbidden_attr.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::ForbiddenAttribute { .. }))
    );
}

pub(crate) fn test_forbidden_type_detection() {
    let source = include_str!("../fixtures/forbidden_types.rs");
    let config = CheckConfig {
        forbid_types: PatternCheck {
            enabled: true,
            patterns: vec![
                Arc::from("Arc<String>"),
                Arc::from("Arc<Vec<*>>"),
                Arc::from("Box<dyn*Error*>"),
            ]
            .into(),
        },
        ..permissive_config()
    };
    let violations = analyze("forbidden_types.rs", source, &config, None)
        .unwrap()
        .violations;

    let type_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ForbiddenType { .. }))
        .collect();
    assert_eq!(type_violations.len(), 4);
}

pub(crate) fn test_forbidden_type_disabled() {
    let source = include_str!("../fixtures/forbidden_types.rs");
    let config = CheckConfig {
        forbid_types: PatternCheck {
            enabled: false,
            patterns: vec![Arc::from("Arc<String>")].into(),
        },
        ..permissive_config()
    };
    let violations = analyze("forbidden_types.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::ForbiddenType { .. }))
    );
}

pub(crate) fn test_forbidden_call_detection() {
    let source = include_str!("../fixtures/forbidden_calls.rs");
    let config = CheckConfig {
        forbid_calls: PatternCheck {
            enabled: true,
            patterns: vec![
                Arc::from(".unwrap()"),
                Arc::from(".expect(*)"),
                Arc::from(".clone()"),
            ]
            .into(),
        },
        ..permissive_config()
    };
    let violations = analyze("forbidden_calls.rs", source, &config, None)
        .unwrap()
        .violations;

    let call_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ForbiddenCall { .. }))
        .collect();
    assert_eq!(call_violations.len(), 3);
}

pub(crate) fn test_forbidden_macro_detection() {
    let source = include_str!("../fixtures/forbidden_macros.rs");
    let config = CheckConfig {
        forbid_macros: PatternCheck {
            enabled: true,
            patterns: vec![
                Arc::from("panic!"),
                Arc::from("todo!"),
                Arc::from("unimplemented!"),
                Arc::from("dbg!"),
                Arc::from("println!"),
            ]
            .into(),
        },
        ..permissive_config()
    };
    let violations = analyze("forbidden_macros.rs", source, &config, None)
        .unwrap()
        .violations;

    let macro_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ForbiddenMacro { .. }))
        .collect();
    assert_eq!(macro_violations.len(), 5);
}
