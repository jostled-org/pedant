//! Mixed concerns, inline tests, and discarded results.

use crate::common::permissive_config;
use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;

pub(crate) fn test_mixed_concerns_detection() {
    let source = include_str!("../fixtures/mixed_concerns.rs");
    let config = CheckConfig {
        check_mixed_concerns: true,
        ..permissive_config()
    };
    let violations = analyze("mixed_concerns.rs", source, &config, None)
        .unwrap()
        .violations;

    let mc_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::MixedConcerns))
        .collect();
    assert_eq!(mc_violations.len(), 1);
    assert!(
        mc_violations[0]
            .message
            .contains("disconnected type groups")
    );
}

pub(crate) fn test_mixed_concerns_clean() {
    let source = include_str!("../fixtures/mixed_concerns_clean.rs");
    let config = CheckConfig {
        check_mixed_concerns: true,
        ..permissive_config()
    };
    let violations = analyze("mixed_concerns_clean.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::MixedConcerns))
    );
}

pub(crate) fn test_mixed_concerns_body_coupling() {
    let source = include_str!("../fixtures/mixed_concerns_body.rs");
    let config = CheckConfig {
        check_mixed_concerns: true,
        ..permissive_config()
    };
    let violations = analyze("mixed_concerns_body.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::MixedConcerns))
    );
}

pub(crate) fn test_mixed_concerns_connects_generic_alias_targets_and_arguments() {
    let source = include_str!("../fixtures/mixed_concerns_generic_aliases.rs");
    let config = CheckConfig {
        check_mixed_concerns: true,
        ..permissive_config()
    };
    let violations = analyze("mixed_concerns_generic_aliases.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|violation| !matches!(violation.violation_type, ViolationType::MixedConcerns)),
        "generic aliases connect their authority, marker arguments, and consumers: {violations:?}",
    );
}

pub(crate) fn test_mixed_concerns_disabled() {
    let source = include_str!("../fixtures/mixed_concerns.rs");
    let violations = analyze("mixed_concerns.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::MixedConcerns))
    );
}

pub(crate) fn test_inline_tests_detection() {
    let source = include_str!("../fixtures/inline_tests.rs");
    let config = CheckConfig {
        check_inline_tests: true,
        ..permissive_config()
    };
    let violations = analyze("inline_tests.rs", source, &config, None)
        .unwrap()
        .violations;

    let it_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::InlineTests))
        .collect();
    assert_eq!(it_violations.len(), 1);
    assert!(it_violations[0].message.contains("tests"));
}

pub(crate) fn test_inline_tests_disabled() {
    let source = include_str!("../fixtures/inline_tests.rs");
    let violations = analyze("inline_tests.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::InlineTests))
    );
}

pub(crate) fn test_let_underscore_result_detection() {
    let source = include_str!("../fixtures/let_underscore_result.rs");
    let config = CheckConfig {
        check_let_underscore_result: true,
        ..permissive_config()
    };
    let violations = analyze("let_underscore_result.rs", source, &config, None)
        .unwrap()
        .violations;

    let lur_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::LetUnderscoreResult))
        .collect();
    assert_eq!(lur_violations.len(), 3);
    assert_eq!(lur_violations[0].line, 5);
    assert_eq!(lur_violations[1].line, 9);
    assert_eq!(lur_violations[2].line, 13);
    assert!(
        lur_violations
            .iter()
            .all(|v| v.violation_type.code() == "let-underscore-result")
    );
}

pub(crate) fn test_let_underscore_result_disabled() {
    let source = include_str!("../fixtures/let_underscore_result.rs");
    let violations = analyze(
        "let_underscore_result.rs",
        source,
        &permissive_config(),
        None,
    )
    .unwrap()
    .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::LetUnderscoreResult))
    );
}

pub(crate) fn test_let_underscore_result_no_init() {
    let source = r#"
fn no_init() {
    let _;
    let x = 5;
}
"#;
    let config = CheckConfig {
        check_let_underscore_result: true,
        ..permissive_config()
    };
    let violations = analyze("no_init.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::LetUnderscoreResult))
    );
}

pub(crate) fn test_let_underscore_result_write_to_string_suppressed() {
    let source = include_str!("../fixtures/let_underscore_result_suppressed.rs");
    let config = CheckConfig {
        check_let_underscore_result: true,
        ..permissive_config()
    };
    let violations = analyze("let_underscore_result_suppressed.rs", source, &config, None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::LetUnderscoreResult))
    );
}

pub(crate) fn test_let_underscore_result_write_to_non_string_not_suppressed() {
    let source = r#"
use std::fmt::Write;

fn write_to_vec() {
    let mut buf: Vec<u8> = Vec::new();
    let _ = write!(buf, "x");
}

fn write_to_unknown() {
    let _ = write!(stderr, "y");
}
"#;
    let config = CheckConfig {
        check_let_underscore_result: true,
        ..permissive_config()
    };
    let violations = analyze("non_string.rs", source, &config, None)
        .unwrap()
        .violations;

    let lur_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::LetUnderscoreResult))
        .collect();
    assert_eq!(lur_violations.len(), 2);
}

pub(crate) fn test_let_underscore_result_write_untyped_not_suppressed() {
    let source = r#"
use std::fmt::Write;

fn write_to_untyped() {
    let mut buf = String::new();
    let _ = write!(buf, "x");
}
"#;
    let config = CheckConfig {
        check_let_underscore_result: true,
        ..permissive_config()
    };
    let violations = analyze("untyped.rs", source, &config, None)
        .unwrap()
        .violations;

    let lur_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::LetUnderscoreResult))
        .collect();
    assert_eq!(lur_violations.len(), 1);
}
