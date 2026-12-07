//! The `lint_str` and `lint_file` entry points.

use pedant_core::violation::ViolationType;
use pedant_core::{Config, lint_file, lint_str};

pub(crate) fn test_lint_str_api() {
    let source = r#"
fn nested() {
    if true {
        if false {
            println!("nested");
        }
    }
}
"#;
    let config = Config::default();
    let violations = lint_str(source, &config).unwrap().violations;

    assert!(!violations.is_empty());
    assert!(
        violations
            .iter()
            .any(|v| v.violation_type == ViolationType::NestedIf)
    );
}

pub(crate) fn test_lint_file_api() {
    use std::path::Path;

    let path = Path::new("tests/fixtures/nested_if.rs");
    let config = Config {
        max_depth: 10,
        ..Config::default()
    };
    let violations = lint_file(path, &config).unwrap().violations;

    assert!(!violations.is_empty());
    assert!(
        violations
            .iter()
            .any(|v| v.violation_type == ViolationType::NestedIf)
    );
}
