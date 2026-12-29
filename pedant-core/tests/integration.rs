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

/// The facts one walk extracts from a Kotlin source.
#[cfg(feature = "kotlin-ir")]
#[path = "kotlin_style_support/facts.rs"]
mod kotlin_facts;

/// The types a Kotlin source declares, and how they connect.
#[cfg(feature = "kotlin-ir")]
#[path = "kotlin_style_support/types.rs"]
mod kotlin_types;

/// Deeply nested and wide Kotlin sources, read in bounded time.
#[cfg(feature = "kotlin-ir")]
#[path = "kotlin_style_support/nesting.rs"]
mod kotlin_nesting;

/// How often a Kotlin source is parsed.
#[cfg(feature = "kotlin-ir")]
#[path = "kotlin_style_support/ownership.rs"]
mod kotlin_ownership;

/// What the shared checks report on Kotlin.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/checks.rs"]
mod kotlin_checks;

/// Which checks run on a Kotlin path.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/config.rs"]
mod kotlin_config;

/// Whether a `throw` in a clause passes on what the clause caught.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/causes.rs"]
mod kotlin_causes;

/// Each Kotlin check fires on its pattern and no near miss.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/idioms.rs"]
mod kotlin_idioms;

/// What a Kotlin `catch` clause is told, and where code can be cancelled.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/cancellation.rs"]
mod kotlin_cancellation;

/// What other files can see, what a script is, and what can be replaced.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/scope.rs"]
mod kotlin_scope;

/// The exact message of each Kotlin check.
#[cfg(feature = "kotlin-checks")]
#[path = "kotlin_style_support/messages.rs"]
mod kotlin_messages;

/// One entry for every language that has a style pass of its own.
#[cfg(all(feature = "script-checks", feature = "kotlin-checks"))]
#[path = "kotlin_style_support/entry.rs"]
mod source_entry;

/// A build that judges scripts and not Kotlin.
#[cfg(all(feature = "script-checks", not(feature = "kotlin-checks")))]
#[path = "script_style_support/kotlin_absent.rs"]
mod kotlin_absent;

/// What the style cases of Go, Python, and Bash share.
#[cfg(any(
    feature = "go-checks",
    feature = "python-checks",
    feature = "bash-checks"
))]
#[path = "source_style_support/mod.rs"]
mod source_style;

/// Go style: the shared checks, each Go check, and hostile sources.
#[cfg(feature = "go-checks")]
#[path = "go_style_support/mod.rs"]
mod go_style;

/// Python style: the shared checks, each Python check, and hostile sources.
#[cfg(feature = "python-checks")]
#[path = "python_style_support/mod.rs"]
mod python_style;

/// Bash style: the shared checks, each Bash check, and hostile sources.
#[cfg(feature = "bash-checks")]
#[path = "bash_style_support/mod.rs"]
mod bash_style;

/// Configs the style cases start from.
#[path = "integration_support/common.rs"]
mod common;

/// Nesting depth, nested conditionals, and `else` chains in Rust source.
#[path = "integration_support/nesting.rs"]
mod nesting;

/// The exact message of each check whose judge serves more than one language.
#[path = "integration_support/messages.rs"]
mod messages;

#[path = "integration_support/rationale.rs"]
mod rationale;
/// The rationale of each check.
#[path = "integration_support/readme_catalog.rs"]
mod readme_catalog;

/// Each Kotlin rationale names the fixes its reader chooses between.
#[path = "integration_support/language_rationale.rs"]
mod language_rationale;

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

cases!(#[cfg(feature = "kotlin-ir")] kotlin_facts: [
    kotlin_control_flow_uses_the_rust_vocabulary,
    kotlin_function_values_add_no_level,
    kotlin_else_if_sits_at_its_chain_head,
    kotlin_control_flow_names_its_function_and_loops,
    kotlin_callables_carry_name_span_params_and_body_lines,
    kotlin_error_tree_refuses_with_its_position,
    kotlin_sites_carry_kind_span_and_detail,
]);

cases!(#[cfg(feature = "kotlin-ir")] kotlin_types: [
    kotlin_types_count_their_own_non_override_methods,
    kotlin_forwarders_hand_the_whole_job_to_a_property,
    kotlin_type_graph_edges_follow_the_mixed_concerns_meaning,
    kotlin_script_statements_connect_the_types_they_name,
]);

cases!(#[cfg(feature = "kotlin-ir")] kotlin_nesting: [
    nested_kotlin_control_flow_reads_in_bounded_time,
    kotlin_comment_runs_read_in_bounded_time,
    wide_kotlin_declarations_read_in_bounded_time,
    nested_and_wide_kotlin_sites_read_in_bounded_time,
    a_kotlin_lookup_ends_within_a_fixed_number_of_levels,
]);

cases!(#[cfg(feature = "kotlin-ir")] kotlin_ownership: [
    kotlin_extraction_binds_one_session,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_ownership: [
    kotlin_style_pass_extracts_once,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_checks: [
    shared_checks_judge_kotlin,
    kotlin_else_chains_and_bans_name_when,
    kotlin_forwarders_count_when_configured,
    kotlin_violations_come_back_in_source_order,
    source_style_judges_kotlin_by_its_path,
    refused_kotlin_source_returns_no_violations,
]);

cases!(language_rationale: [
    language_rationales_name_their_alternatives,
    each_kotlin_rationale_is_exact,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_idioms: [
    kotlin_error_checks_fire_on_their_pattern,
    kotlin_coroutine_checks_fire_on_their_pattern,
    kotlin_declaration_checks_fire_on_their_pattern,
    kotlin_shape_checks_fire_on_their_pattern,
    gradle_test_source_sets_follow_the_rule,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_causes: [
    a_caught_exception_is_followed_to_the_one_thrown,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_cancellation: [
    one_verdict_per_catch_clause,
    a_clause_falls_to_the_next_check_that_is_on,
    clause_verdicts_stand_at_the_clause_and_name_its_type,
    suspend_context_follows_the_rule,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_scope: [
    every_mutable_spelling_is_read,
    only_a_visible_declaration_is_judged,
    a_script_exposes_nothing_and_is_its_own_main,
    a_dispatcher_is_judged_where_nothing_can_replace_it,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_messages: [
    each_kotlin_message_is_exact,
]);

cases!(#[cfg(feature = "kotlin-checks")] kotlin_config: [
    a_disabled_path_skips_kotlin_style,
    a_shared_switch_silences_its_check_on_kotlin,
    kotlin_checks_are_off_until_config_turns_each_on,
]);

cases!(#[cfg(all(feature = "script-checks", feature = "kotlin-checks"))] source_entry: [
    source_style_chooses_by_path,
    the_deprecated_entry_judges_scripts_alone,
]);

cases!(#[cfg(all(feature = "script-checks", not(feature = "kotlin-checks")))] kotlin_absent: [
    kotlin_path_has_no_style_without_kotlin_checks,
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

cases!(messages: [
    rust_messages_match_the_golden,
]);

cases!(#[cfg(feature = "script-checks")] messages: [
    script_messages_match_the_golden,
]);

cases!(readme_catalog: [
    kotlin_check_row_lists_exactly_the_kotlin_codes,
    check_table_lists_every_check_once,
    readme_language_lists_name_kotlin,
    readme_build_hook_note_names_the_context_table,
]);

cases!(rationale: [
    every_rationale_matches_the_golden,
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
    test_supply_chain_rules_are_exact_and_unique,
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
