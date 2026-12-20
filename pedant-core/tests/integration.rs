#![cfg(feature = "checks")]

/// Register each named case of a support module as a test of this root, so
/// every case keeps the name it had before the root was split into modules.
macro_rules! cases {
    (#[$gate:meta] $module:ident: [$($name:ident),+ $(,)?]) => {
        $(
            #[$gate]
            #[test]
            fn $name() {
                $module::$name();
            }
        )+
    };
    ($module:ident: [$($name:ident),+ $(,)?]) => {
        $(
            #[test]
            fn $name() {
                $module::$name();
            }
        )+
    };
}

/// The facts one walk extracts from a JavaScript, TypeScript, or TSX source.
///
/// The `#[path]` attributes keep these files beside this root rather than in
/// `tests/integration/`, which pedant's `conflicting-module-root` rule rejects.
#[cfg(feature = "script-checks")]
#[path = "script_style_support/facts.rs"]
mod script_facts;

/// Deeply nested and wide scripts, read in bounded time.
#[cfg(feature = "script-checks")]
#[path = "script_style_support/nesting.rs"]
mod script_nesting;

/// Each script check's pattern and near miss.
#[cfg(feature = "script-checks")]
#[path = "script_style_support/checks.rs"]
mod script_checks;

/// Which script checks run: defaults, `.pedant.toml`, and path overrides.
#[cfg(feature = "script-checks")]
#[path = "script_style_support/config.rs"]
mod script_config;

/// Svelte components: script checks over their regions, and the Svelte checks.
#[cfg(feature = "script-checks")]
#[path = "script_style_support/component.rs"]
mod script_component;

/// Configs the style cases start from.
#[path = "integration_support/common.rs"]
mod common;

/// Nesting depth, nested conditionals, and `else` chains in Rust source.
#[path = "integration_support/nesting.rs"]
mod nesting;

/// Configured bans on attributes, types, calls, and macros.
#[path = "integration_support/forbidden.rs"]
mod forbidden;

/// The `lint_str` and `lint_file` entry points.
#[path = "integration_support/api.rs"]
mod api;

/// The `else` and `unsafe` keyword bans.
#[path = "integration_support/forbidden_keywords.rs"]
mod forbidden_keywords;

/// Dynamic dispatch, clones in loops, and default hashers.
#[path = "integration_support/dispatch.rs"]
mod dispatch;

/// Mixed concerns, inline tests, and discarded results.
#[path = "integration_support/structure.rs"]
mod structure;

/// Parameter counts, body and file length, module roots, and method counts.
#[path = "integration_support/size.rs"]
mod size;

/// Item-visibility policies and ungated test APIs.
#[path = "integration_support/visibility.rs"]
mod visibility;

/// Path-override precedence and config-file key validation.
#[path = "integration_support/config.rs"]
mod config;

/// Generic binding names.
#[path = "integration_support/naming.rs"]
mod naming;

cases!(#[cfg(feature = "script-checks")] script_facts: [
    script_dialect_follows_the_path,
    script_facts_record_depth_branch_and_else_links,
    script_facts_name_functions_and_count_their_parts,
    script_facts_count_class_methods_and_forwarders,
    script_facts_locate_each_site,
    script_depth_skips_for_headers_and_carries_through_callbacks,
    script_sites_come_in_source_order,
    script_extraction_refuses_a_tree_with_errors,
]);

cases!(#[cfg(feature = "script-checks")] script_nesting: [
    nested_script_control_flow_reads_in_bounded_time,
    nested_script_sites_read_in_bounded_time,
    nested_script_writes_read_in_bounded_time,
    nested_assignment_targets_read_in_bounded_time,
    nested_script_patterns_read_without_the_stack,
    script_comment_runs_read_in_bounded_time,
    wide_script_declarations_read_in_bounded_time,
    many_states_and_writes_are_judged_in_bounded_time,
    script_context_ends_where_its_node_does,
]);

cases!(#[cfg(feature = "script-checks")] script_checks: [
    each_script_check_fires_on_its_pattern_and_not_on_the_near_miss,
    script_violations_come_back_in_source_order,
    forwarders_count_when_configured,
    script_checks_are_in_the_catalog,
]);

cases!(#[cfg(feature = "script-checks")] script_config: [
    new_script_checks_are_off_by_default,
    reused_nesting_checks_keep_their_defaults_on_scripts,
    config_file_switches_each_script_check_on,
    path_override_switches_a_script_check_off,
]);

cases!(#[cfg(feature = "script-checks")] script_component: [
    each_svelte_check_fires_on_its_pattern_and_not_on_the_near_miss,
    script_checks_judge_every_region_at_its_component_position,
    template_wrappers_raise_nothing_of_their_own,
    the_file_size_check_counts_the_whole_component,
    rune_checks_judge_rune_modules_and_component_checks_stay_in_components,
    svelte_checks_are_off_by_default_and_switch_on_from_the_config_file,
    svelte_checks_are_in_the_catalog,
    an_unreadable_component_or_region_is_refused_where_it_fails,
    component_facts_are_in_the_markup_dialect,
    svelte_markup_the_grammar_misreads_is_read_whole,
]);

cases!(nesting: [
    test_nested_if_detection,
    test_if_in_match_detection,
    test_nested_match_detection,
    test_deep_nesting_detection,
    test_else_chain_detection,
    test_clean_code_no_violations,
    test_disabled_checks,
    test_custom_max_depth,
]);

cases!(forbidden: [
    test_forbidden_attribute_detection,
    test_forbidden_attribute_disabled,
    test_forbidden_type_detection,
    test_forbidden_type_disabled,
    test_forbidden_call_detection,
    test_forbidden_macro_detection,
]);

cases!(api: [
    test_lint_str_api,
    test_lint_file_api,
]);

cases!(forbidden_keywords: [
    test_forbidden_else,
    test_forbidden_unsafe,
]);

cases!(dispatch: [
    test_dyn_return_detection,
    test_dyn_return_disabled,
    test_dyn_param_detection,
    test_dyn_param_disabled,
    test_vec_box_dyn_detection,
    test_dyn_field_detection,
    test_dyn_field_disabled,
    test_clone_in_loop_detection,
    test_clone_in_loop_disabled,
    test_default_hasher_detection,
    test_default_hasher_disabled,
]);

cases!(structure: [
    test_mixed_concerns_detection,
    test_mixed_concerns_clean,
    test_mixed_concerns_body_coupling,
    test_mixed_concerns_connects_generic_alias_targets_and_arguments,
    test_mixed_concerns_disabled,
    test_inline_tests_detection,
    test_inline_tests_disabled,
    test_let_underscore_result_detection,
    test_let_underscore_result_disabled,
    test_let_underscore_result_no_init,
    test_let_underscore_result_write_to_string_suppressed,
    test_let_underscore_result_write_to_non_string_not_suppressed,
    test_let_underscore_result_write_untyped_not_suppressed,
]);

cases!(size: [
    test_high_param_count_detected,
    test_high_param_count_below_threshold,
    test_high_param_count_excludes_self,
    test_high_param_count_disabled_by_default,
    test_long_function_body_detected,
    test_long_function_body_at_threshold_is_clean,
    test_long_function_body_disabled_by_default,
    test_module_root_definitions_detected,
    test_module_root_definitions_clean_root,
    test_module_root_definitions_ignores_non_root_files,
    test_module_root_definitions_disabled_by_default,
    test_module_root_definitions_honors_custom_root_list,
    test_large_source_file_deny_tier,
    test_large_source_file_warn_tier,
    test_large_source_file_below_warn_is_clean,
    test_large_source_file_deny_takes_precedence_over_warn,
    test_large_source_file_zero_threshold_disables_tier,
    test_large_source_file_disabled_by_default,
    test_high_method_count_flags_god_object_excluding_forwarders,
    test_high_method_count_counts_forwarders_when_configured,
    test_high_method_count_below_threshold_is_clean,
    test_high_method_count_disabled_by_default,
]);

cases!(visibility: [
    test_item_visibility_all_labels_clean,
    test_item_visibility_wrong_visibility,
    test_item_visibility_missing,
    test_item_visibility_wrong_kind,
    test_item_visibility_duplicate,
    test_item_visibility_ignores_non_matching_path,
    test_item_visibility_disabled,
    test_item_visibility_json_exposes_expected_and_observed,
    test_ungated_test_api_flags_ungated_items_only,
    test_ungated_test_api_honors_configured_feature,
    test_ungated_test_api_honors_custom_patterns,
    test_ungated_test_api_only_under_src,
    test_ungated_test_api_disabled_by_default,
]);

cases!(config: [
    test_path_override_precedence_matches_documented_behavior,
    test_path_override_disabled_most_specific_wins,
    test_config_file_rejects_unknown_top_level_key,
    test_config_file_rejects_unknown_path_override_key,
]);

cases!(naming: [
    test_generic_naming_detection,
    test_generic_naming_disabled,
    test_generic_naming_custom_config,
]);
