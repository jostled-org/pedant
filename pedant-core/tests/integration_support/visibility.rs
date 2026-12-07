//! Item-visibility policies and ungated test APIs.

use crate::common::permissive_config;
use pedant_core::check_config::{CheckConfig, ItemVisibilityRule};
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;
use std::sync::Arc;

const VISIBILITY_PATH: &str = "d9x-daemon/src/server/state.rs";

fn vis_rule(kind: &str, name: &str, visibility: &str) -> ItemVisibilityRule {
    ItemVisibilityRule {
        path: VISIBILITY_PATH.into(),
        kind: kind.into(),
        name: name.into(),
        visibility: visibility.into(),
    }
}

fn vis_config(rules: Vec<ItemVisibilityRule>) -> CheckConfig {
    CheckConfig {
        check_item_visibility_policy: true,
        item_visibility_policy: rules.into(),
        ..permissive_config()
    }
}

fn vis_findings(
    path: &str,
    source: &str,
    config: &CheckConfig,
) -> Vec<pedant_core::violation::Violation> {
    analyze(path, source, config, None)
        .unwrap()
        .violations
        .into_iter()
        .filter(|v| matches!(v.violation_type, ViolationType::ItemVisibilityPolicy { .. }))
        .collect()
}

pub(crate) fn test_item_visibility_all_labels_clean() {
    let source = include_str!("../fixtures/item_visibility.rs");
    let config = vis_config(vec![
        vis_rule("struct", "DaemonState", "pub(super)"),
        vis_rule("struct", "Widget", "pub"),
        vis_rule("enum", "Mode", "pub(crate)"),
        vis_rule("struct", "Scoped", "pub(in crate::server)"),
        vis_rule("fn", "helper", "private"),
    ]);
    assert!(vis_findings(VISIBILITY_PATH, source, &config).is_empty());
}

pub(crate) fn test_item_visibility_wrong_visibility() {
    let source = include_str!("../fixtures/item_visibility.rs");
    let config = vis_config(vec![vis_rule("struct", "DaemonState", "pub")]);
    let hits = vis_findings(VISIBILITY_PATH, source, &config);
    assert_eq!(hits.len(), 1);
    let detail = hits[0].violation_type.visibility_detail().unwrap();
    assert_eq!(&*detail.subject, "DaemonState");
    assert_eq!(&*detail.expected, "pub");
    assert_eq!(&*detail.observed, "pub(super)");
}

pub(crate) fn test_item_visibility_missing() {
    let source = include_str!("../fixtures/item_visibility.rs");
    let config = vis_config(vec![vis_rule("struct", "Absent", "pub")]);
    let hits = vis_findings(VISIBILITY_PATH, source, &config);
    assert_eq!(hits.len(), 1);
    assert_eq!(
        &*hits[0].violation_type.visibility_detail().unwrap().observed,
        "missing"
    );
}

pub(crate) fn test_item_visibility_wrong_kind() {
    let source = include_str!("../fixtures/item_visibility.rs");
    // Mode is an enum, not a struct.
    let config = vis_config(vec![vis_rule("struct", "Mode", "pub(crate)")]);
    let hits = vis_findings(VISIBILITY_PATH, source, &config);
    assert_eq!(hits.len(), 1);
    assert_eq!(
        &*hits[0].violation_type.visibility_detail().unwrap().observed,
        "wrong-kind"
    );
}

pub(crate) fn test_item_visibility_duplicate() {
    let config = vis_config(vec![vis_rule("struct", "Dup", "pub")]);
    let hits = vis_findings(VISIBILITY_PATH, "pub struct Dup; pub struct Dup;", &config);
    assert_eq!(hits.len(), 1);
    assert_eq!(
        &*hits[0].violation_type.visibility_detail().unwrap().observed,
        "duplicate"
    );
}

pub(crate) fn test_item_visibility_ignores_non_matching_path() {
    let source = include_str!("../fixtures/item_visibility.rs");
    let config = vis_config(vec![vis_rule("struct", "DaemonState", "pub")]);
    // Rule targets VISIBILITY_PATH; analyzing a different file must not fire it.
    assert!(vis_findings("other/module.rs", source, &config).is_empty());
}

pub(crate) fn test_item_visibility_disabled() {
    let source = include_str!("../fixtures/item_visibility.rs");
    let config = CheckConfig {
        check_item_visibility_policy: false,
        item_visibility_policy: vec![vis_rule("struct", "DaemonState", "pub")].into(),
        ..permissive_config()
    };
    assert!(vis_findings(VISIBILITY_PATH, source, &config).is_empty());
}

pub(crate) fn test_item_visibility_json_exposes_expected_and_observed() {
    use pedant_core::json_format::JsonViolation;
    let source = include_str!("../fixtures/item_visibility.rs");
    let config = vis_config(vec![vis_rule("struct", "DaemonState", "pub")]);
    let hits = vis_findings(VISIBILITY_PATH, source, &config);
    let json = serde_json::to_value(JsonViolation::from(&hits[0])).unwrap();
    assert_eq!(json["check"], "item-visibility-policy");
    assert_eq!(json["subject"], "DaemonState");
    assert_eq!(json["expected"], "pub");
    assert_eq!(json["observed"], "pub(super)");
}

const TEST_API_SRC_PATH: &str = "mycrate/src/helpers.rs";

fn ungated_findings(path: &str, config: &CheckConfig) -> Vec<pedant_core::violation::Violation> {
    let source = include_str!("../fixtures/ungated_test_api.rs");
    analyze(path, source, config, None)
        .unwrap()
        .violations
        .into_iter()
        .filter(|v| matches!(v.violation_type, ViolationType::UngatedTestApi))
        .collect()
}

pub(crate) fn test_ungated_test_api_flags_ungated_items_only() {
    let config = CheckConfig {
        check_ungated_test_api: true,
        ..permissive_config()
    };
    let hits = ungated_findings(TEST_API_SRC_PATH, &config);
    let names: Vec<&str> = hits.iter().map(|v| v.message.as_ref()).collect();
    // build_for_tests, cleanup_for_tests (mod not gated), and the scratch type.
    assert_eq!(hits.len(), 3, "got: {names:?}");
    assert!(names.iter().any(|m| m.contains("build_for_tests")));
    assert!(names.iter().any(|m| m.contains("cleanup_for_tests")));
    assert!(names.iter().any(|m| m.contains("scratch_for_tests")));
    // Gated on the item, and gated by the enclosing module: both clean.
    assert!(names.iter().all(|m| !m.contains("make_fixture_for_tests")));
    assert!(names.iter().all(|m| !m.contains("seed_for_tests")));
}

pub(crate) fn test_ungated_test_api_honors_configured_feature() {
    // With a different required feature, the `test-support`-gated items no
    // longer count as gated, so all five test-only items are flagged.
    let config = CheckConfig {
        check_ungated_test_api: true,
        test_support_feature: Arc::from("internal-only"),
        ..permissive_config()
    };
    assert_eq!(ungated_findings(TEST_API_SRC_PATH, &config).len(), 5);
}

pub(crate) fn test_ungated_test_api_honors_custom_patterns() {
    let config = CheckConfig {
        check_ungated_test_api: true,
        test_api_patterns: [Arc::from("build_*")].into(),
        ..permissive_config()
    };
    let hits = ungated_findings(TEST_API_SRC_PATH, &config);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].message.contains("build_for_tests"));
}

pub(crate) fn test_ungated_test_api_only_under_src() {
    let config = CheckConfig {
        check_ungated_test_api: true,
        ..permissive_config()
    };
    // Same source outside a `src/` path is not subject to the check.
    assert!(ungated_findings("mycrate/tests/helpers.rs", &config).is_empty());
}

pub(crate) fn test_ungated_test_api_disabled_by_default() {
    assert!(ungated_findings(TEST_API_SRC_PATH, &permissive_config()).is_empty());
}
