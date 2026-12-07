//! Dynamic dispatch, clones in loops, and default hashers.

use crate::common::permissive_config;
use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;

pub(crate) fn test_dyn_return_detection() {
    let source = include_str!("../fixtures/dyn_return.rs");
    let config = CheckConfig {
        check_dyn_return: true,
        ..permissive_config()
    };
    let violations = analyze("dyn_return.rs", source, &config, None)
        .unwrap()
        .violations;

    let dyn_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::DynReturn))
        .collect();
    assert_eq!(dyn_violations.len(), 2);
}

pub(crate) fn test_dyn_return_disabled() {
    let source = include_str!("../fixtures/dyn_return.rs");
    let violations = analyze("dyn_return.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::DynReturn))
    );
}

pub(crate) fn test_dyn_param_detection() {
    let source = include_str!("../fixtures/dyn_param.rs");
    let config = CheckConfig {
        check_dyn_param: true,
        ..permissive_config()
    };
    let violations = analyze("dyn_param.rs", source, &config, None)
        .unwrap()
        .violations;

    let dyn_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::DynParam))
        .collect();
    assert_eq!(dyn_violations.len(), 2);
}

pub(crate) fn test_dyn_param_disabled() {
    let source = include_str!("../fixtures/dyn_param.rs");
    let violations = analyze("dyn_param.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::DynParam))
    );
}

pub(crate) fn test_vec_box_dyn_detection() {
    let source = include_str!("../fixtures/vec_box_dyn.rs");
    let config = CheckConfig {
        check_vec_box_dyn: true,
        ..permissive_config()
    };
    let violations = analyze("vec_box_dyn.rs", source, &config, None)
        .unwrap()
        .violations;

    let vbd_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::VecBoxDyn))
        .collect();
    assert_eq!(vbd_violations.len(), 2);
}

pub(crate) fn test_dyn_field_detection() {
    let source = include_str!("../fixtures/dyn_field.rs");
    let config = CheckConfig {
        check_dyn_field: true,
        ..permissive_config()
    };
    let violations = analyze("dyn_field.rs", source, &config, None)
        .unwrap()
        .violations;

    let field_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::DynField))
        .collect();
    assert_eq!(field_violations.len(), 3);
}

pub(crate) fn test_dyn_field_disabled() {
    let source = include_str!("../fixtures/dyn_field.rs");
    let violations = analyze("dyn_field.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::DynField))
    );
}

pub(crate) fn test_clone_in_loop_detection() {
    let source = include_str!("../fixtures/clone_in_loop.rs");
    let config = CheckConfig {
        check_clone_in_loop: true,
        ..permissive_config()
    };
    let violations = analyze("clone_in_loop.rs", source, &config, None)
        .unwrap()
        .violations;

    let clone_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::CloneInLoop))
        .collect();
    assert_eq!(clone_violations.len(), 4);
}

pub(crate) fn test_clone_in_loop_disabled() {
    let source = include_str!("../fixtures/clone_in_loop.rs");
    let violations = analyze("clone_in_loop.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::CloneInLoop))
    );
}

pub(crate) fn test_default_hasher_detection() {
    let source = include_str!("../fixtures/default_hasher.rs");
    let config = CheckConfig {
        check_default_hasher: true,
        ..permissive_config()
    };
    let violations = analyze("default_hasher.rs", source, &config, None)
        .unwrap()
        .violations;

    let hasher_violations: Vec<_> = violations
        .iter()
        .filter(|v| matches!(v.violation_type, ViolationType::DefaultHasher))
        .collect();
    assert_eq!(hasher_violations.len(), 4);
}

pub(crate) fn test_default_hasher_disabled() {
    let source = include_str!("../fixtures/default_hasher.rs");
    let violations = analyze("default_hasher.rs", source, &permissive_config(), None)
        .unwrap()
        .violations;

    assert!(
        violations
            .iter()
            .all(|v| !matches!(v.violation_type, ViolationType::DefaultHasher))
    );
}
