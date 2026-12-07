//! Generic binding names.

use crate::common::permissive_config;
use pedant_core::check_config::{CheckConfig, NamingCheck};
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;
use std::sync::Arc;

fn naming_config() -> CheckConfig {
    CheckConfig {
        check_naming: NamingCheck {
            enabled: true,
            ..NamingCheck::default()
        },
        ..permissive_config()
    }
}

pub(crate) fn test_generic_naming_detection() {
    let source = include_str!("../fixtures/generic_naming.rs");
    let violations = analyze("generic_naming.rs", source, &naming_config(), None)
        .unwrap()
        .violations;

    let naming_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::GenericNaming))
        .collect();
    // bad() and non_math() should be flagged
    assert_eq!(naming_violations.len(), 2);
}

pub(crate) fn test_generic_naming_disabled() {
    let source = include_str!("../fixtures/generic_naming.rs");
    let violations = analyze("generic_naming.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::GenericNaming))
    );
}

pub(crate) fn test_generic_naming_custom_config() {
    let source = include_str!("../fixtures/generic_naming.rs");
    let config = CheckConfig {
        check_naming: NamingCheck {
            enabled: true,
            generic_names: vec![Arc::from("config")].into(),
            min_generic_count: 1,
            ..NamingCheck::default()
        },
        ..permissive_config()
    };
    let violations = analyze("generic_naming.rs", source, &config, None)
        .unwrap()
        .violations;

    let naming_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::GenericNaming))
        .collect();
    assert!(
        naming_violations
            .iter()
            .any(|v| v.message.contains("config"))
    );
}
