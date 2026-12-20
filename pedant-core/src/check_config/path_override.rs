use serde::Deserialize;

use super::naming::NamingOverride;
use super::pattern::PatternOverride;

/// Per-path overrides (e.g., for `tests/**`). `None` inherits from base config.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PathOverride {
    /// `Some(false)` disables all checks for matched paths.
    pub enabled: Option<bool>,
    /// Replace nesting depth limit.
    pub max_depth: Option<usize>,
    /// Replace maximum parameter count.
    pub max_params: Option<usize>,
    /// Replace function body line ceiling.
    pub max_function_body_lines: Option<usize>,
    /// Replace the `large-source-file` warning line ceiling. Pair with a
    /// TOML comment recording why this path is allowed to be large.
    pub source_file_warn_lines: Option<usize>,
    /// Replace the `large-source-file` denial line ceiling.
    pub source_file_deny_lines: Option<usize>,
    /// Replace the `high-method-count` method ceiling.
    pub max_methods: Option<usize>,
    /// Replace forbidden attribute patterns.
    pub forbid_attributes: Option<PatternOverride>,
    /// Replace forbidden type patterns.
    pub forbid_types: Option<PatternOverride>,
    /// Replace forbidden call patterns.
    pub forbid_calls: Option<PatternOverride>,
    /// Replace forbidden macro patterns.
    pub forbid_macros: Option<PatternOverride>,
    /// Replace generic naming thresholds.
    pub check_naming: Option<NamingOverride>,
    /// Replace nested-if check state.
    pub check_nested_if: Option<bool>,
    /// Replace if-in-match check state.
    pub check_if_in_match: Option<bool>,
    /// Replace nested-match check state.
    pub check_nested_match: Option<bool>,
    /// Replace match-in-if check state.
    pub check_match_in_if: Option<bool>,
    /// Replace else-chain check state.
    pub check_else_chain: Option<bool>,
    /// Replace `else` keyword ban state.
    pub forbid_else: Option<bool>,
    /// Replace `unsafe` block ban state.
    pub forbid_unsafe: Option<bool>,
    /// Replace dyn-return check state.
    pub check_dyn_return: Option<bool>,
    /// Replace dyn-param check state.
    pub check_dyn_param: Option<bool>,
    /// Replace `Vec<Box<dyn T>>` check state.
    pub check_vec_box_dyn: Option<bool>,
    /// Replace dyn-field check state.
    pub check_dyn_field: Option<bool>,
    /// Replace clone-in-loop check state.
    pub check_clone_in_loop: Option<bool>,
    /// Replace default-hasher check state.
    pub check_default_hasher: Option<bool>,
    /// Replace mixed-concerns check state.
    pub check_mixed_concerns: Option<bool>,
    /// Replace inline-tests check state.
    pub check_inline_tests: Option<bool>,
    /// Replace let-underscore-result check state.
    pub check_let_underscore_result: Option<bool>,
    /// Replace high-param-count check state.
    pub check_high_param_count: Option<bool>,
    /// Replace long-function-body check state.
    pub check_long_function_body: Option<bool>,
    /// Replace module-root-definitions check state.
    pub check_module_root_definitions: Option<bool>,
    /// Replace large-source-file check state.
    pub check_large_source_file: Option<bool>,
    /// Replace high-method-count check state.
    pub check_high_method_count: Option<bool>,
    /// Replace the forwarder-counting policy.
    pub count_forwarders: Option<bool>,
    /// Replace item-visibility-policy check state.
    pub check_item_visibility_policy: Option<bool>,
    /// Replace ungated-test-api check state.
    pub check_ungated_test_api: Option<bool>,
    /// Replace conflicting-module-root check state.
    pub check_conflicting_module_root: Option<bool>,
    /// Replace flat-module-family check state.
    pub check_flat_module_family: Option<bool>,
    /// Replace feature-boundary check state.
    pub check_feature_boundary: Option<bool>,
    /// Replace scattered-inherent-impl check state.
    pub check_scattered_inherent_impl: Option<bool>,
    /// Replace explicit-any check state.
    pub check_explicit_any: Option<bool>,
    /// Replace double-assertion check state.
    pub check_double_assertion: Option<bool>,
    /// Replace non-null-assertion check state.
    pub check_non_null_assertion: Option<bool>,
    /// Replace ts-suppression check state.
    pub check_ts_suppression: Option<bool>,
    /// Replace empty-catch check state.
    pub check_empty_catch: Option<bool>,
    /// Replace dropped-error-cause check state.
    pub check_dropped_error_cause: Option<bool>,
    /// Replace async-foreach check state.
    pub check_async_foreach: Option<bool>,
    /// Replace async-promise-executor check state.
    pub check_async_promise_executor: Option<bool>,
    /// Replace json-clone check state.
    pub check_json_clone: Option<bool>,
    /// Replace nested-ternary check state.
    pub check_nested_ternary: Option<bool>,
    /// Replace console-log check state.
    pub check_console_log: Option<bool>,
    /// Replace effect-as-derived check state.
    pub check_effect_as_derived: Option<bool>,
    /// Replace state-never-written check state.
    pub check_state_never_written: Option<bool>,
    /// Replace unbindable-prop-write check state.
    pub check_unbindable_prop_write: Option<bool>,
    /// Replace store-in-component check state.
    pub check_store_in_component: Option<bool>,
    /// Replace svelte-legacy-syntax check state.
    pub check_svelte_legacy_syntax: Option<bool>,
    /// Replace raw-html check state.
    pub check_raw_html: Option<bool>,
    /// Replace not-null-assertion check state.
    pub check_not_null_assertion: Option<bool>,
    /// Replace swallowed-exception check state.
    pub check_swallowed_exception: Option<bool>,
    /// Replace dropped-exception-cause check state.
    pub check_dropped_exception_cause: Option<bool>,
    /// Replace generic-catch check state.
    pub check_generic_catch: Option<bool>,
    /// Replace swallowed-cancellation check state.
    pub check_swallowed_cancellation: Option<bool>,
    /// Replace unstructured-coroutine check state.
    pub check_unstructured_coroutine: Option<bool>,
    /// Replace run-blocking check state.
    pub check_run_blocking: Option<bool>,
    /// Replace hardcoded-dispatcher check state.
    pub check_hardcoded_dispatcher: Option<bool>,
    /// Replace exposed-mutable-state check state.
    pub check_exposed_mutable_state: Option<bool>,
    /// Replace mutable-data-class check state.
    pub check_mutable_data_class: Option<bool>,
    /// Replace lateinit-usage check state.
    pub check_lateinit_usage: Option<bool>,
    /// Replace nested-scope-function check state.
    pub check_nested_scope_function: Option<bool>,
    /// Replace tuple-return check state.
    pub check_tuple_return: Option<bool>,
    /// Replace extension-dump-file check state.
    pub check_extension_dump_file: Option<bool>,
    /// Replace discarded-error check state.
    pub check_discarded_error: Option<bool>,
    /// Replace unstoppable-goroutine check state.
    pub check_unstoppable_goroutine: Option<bool>,
    /// Replace library-panic check state.
    pub check_library_panic: Option<bool>,
    /// Replace stored-context check state.
    pub check_stored_context: Option<bool>,
    /// Replace blocking-in-async check state.
    pub check_blocking_in_async: Option<bool>,
    /// Replace mutable-module-state check state.
    pub check_mutable_module_state: Option<bool>,
    /// Replace hidden-failure check state.
    pub check_hidden_failure: Option<bool>,
    /// Replace unchecked-cd check state.
    pub check_unchecked_cd: Option<bool>,
}
