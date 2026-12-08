//! A Svelte component's style, through the public entry `analyze_component`:
//! every script check over its regions at the positions the author wrote, and
//! each Svelte check on its pattern and quiet on the near miss beside it.

use pedant_core::check_config::{CheckConfig, ConfigFile};
use pedant_core::ir::script::{ScriptDialect, ScriptParseError, extract_component};
use pedant_core::lint::{analyze_component, analyze_script};

use crate::script_checks::silent;

/// The `(code, line, column)` of each violation a component raises.
fn raised(source: &str, config: &CheckConfig) -> Vec<(&'static str, usize, usize)> {
    analyze_component("src/Widget.svelte", source, config)
        .expect("the fixture parses")
        .iter()
        .map(|v| (v.violation_type.code(), v.line, v.column))
        .collect()
}

/// One Svelte check: its switch, a component it fires on at `(line, column)`,
/// and a near miss it must stay quiet on.
struct Row {
    code: &'static str,
    enable: fn(&mut CheckConfig),
    fires: &'static str,
    at: (usize, usize),
    quiet: &'static str,
}

const ROWS: &[Row] = &[
    Row {
        code: "effect-as-derived",
        enable: |c| c.check_effect_as_derived = true,
        fires: "<script>\n  let a = $state(1);\n  let b = $state(0);\n  $effect(() => {\n    b = a * 2;\n  });\n</script>\n",
        at: (4, 3),
        quiet: "<script>\n  let a = $state(1);\n  let b = $state(0);\n  $effect(() => {\n    b = a * 2;\n    save(b);\n  });\n  $effect.pre(() => { document.title = a; });\n  $effect(() => { b += a; });\n</script>\n",
    },
    Row {
        code: "effect-as-derived",
        enable: |c| c.check_effect_as_derived = true,
        fires: "<script>\n  $effect.pre(() => (total = sum(xs)));\n</script>\n",
        at: (2, 3),
        quiet: "<script>\n  $effect.pre(() => sum(xs));\n</script>\n",
    },
    Row {
        code: "state-never-written",
        enable: |c| c.check_state_never_written = true,
        fires: "<script>\n  let n = $state.raw(-1);\n</script>\n",
        at: (2, 7),
        quiet: "<script>\n  let n = $state.raw([-1]);\n</script>\n",
    },
    Row {
        code: "state-never-written",
        enable: |c| c.check_state_never_written = true,
        fires: "<script>\n  let t = $state(`a${b}`);\n</script>\n",
        at: (2, 7),
        quiet: "<script>\n  let t = $state(`a${b}`);\n  t = '';\n</script>\n",
    },
    Row {
        code: "state-never-written",
        enable: |c| c.check_state_never_written = true,
        fires: "<script>\n  let label = $state('Save');\n</script>\n<button>{label}</button>\n",
        at: (2, 7),
        quiet: "<script>\n  let count = $state(0);\n  let name = $state('');\n  let items = $state([]);\n  let el = $state();\n  let open = $state(false);\n  let picked = $state(1);\n  let swap = $state(0);\n  let total = $state(0);\n  let keyed = $state(0);\n  let [first] = $state();\n  let c$ = $state('');\n  function toggle() { open = !open; }\n  [swap] = [1];\n  ({ k: keyed } = obj);\n  function add() { total += 1; }\n</script>\n<button onclick={() => count++}>{count}</button>\n<input bind:value={name} />\n<input bind:value={c$} />\n<div bind:this={el}></div>\n<select bind:picked></select>\n",
    },
    Row {
        code: "unbindable-prop-write",
        enable: |c| c.check_unbindable_prop_write = true,
        fires: "<script>\n  let { open, title = 'x' } = $props();\n</script>\n<button onclick={() => (open = false)}>{title}</button>\n",
        at: (4, 25),
        quiet: "<script>\n  let { open = $bindable(false), value: current = $bindable(), title, label } = $props();\n  function rename(label) { label = 'y'; }\n  if (ready) { let label = 1; label = 2; }\n  for (let label of xs) { label = 0; }\n  for (let label = 0; label < 3; label++) {}\n  try { go(); } catch (label) { label = 1; }\n  current = 1;\n</script>\n<button onclick={() => (open = false)}>x</button>\n{#each rows as title}<button onclick={() => (title = '')}>{title}</button>{/each}\n",
    },
    Row {
        code: "unbindable-prop-write",
        enable: |c| c.check_unbindable_prop_write = true,
        fires: "<script>\n  let { value: current } = $props();\n  function set(next = current) { current = next; }\n</script>\n",
        at: (3, 34),
        quiet: "<script>\n  let { value: current } = $props();\n  function set(current) { current = 1; }\n</script>\n",
    },
    Row {
        code: "unbindable-prop-write",
        enable: |c| c.check_unbindable_prop_write = true,
        fires: "<script>\n  let { size = 1 } = $props();\n  size = 2;\n</script>\n",
        at: (3, 3),
        quiet: "<script>\n  let { size = $bindable(1) } = $props();\n  size = 2;\n</script>\n",
    },
    Row {
        code: "unbindable-prop-write",
        enable: |c| c.check_unbindable_prop_write = true,
        fires: "<script lang=\"ts\">\n  let { label }: { label: string } = $props();\n  label = 'y';\n</script>\n",
        at: (3, 3),
        quiet: "<script lang=\"ts\">\n  let { label }: { label: string } = $props();\n  function rename(label: string) { label = 'y'; }\n</script>\n",
    },
    Row {
        code: "unbindable-prop-write",
        enable: |c| c.check_unbindable_prop_write = true,
        fires: "<script>\n  let { open } = $props();\n  for (open of [1]) { open = 2; }\n</script>\n",
        at: (3, 23),
        quiet: "<script>\n  let { open } = $props();\n  for (const open of [1]) { open = 2; }\n</script>\n",
    },
    Row {
        code: "unbindable-prop-write",
        enable: |c| c.check_unbindable_prop_write = true,
        fires: "<script>\n  let { open } = $props();\n</script>\n<button onclick={() => (open = true)}>x</button>\n",
        at: (4, 25),
        quiet: "<script>\n  let { open } = $props();\n</script>\n{let open = $state(false)}\n<button onclick={() => (open = true)}>x</button>\n",
    },
    Row {
        code: "state-never-written",
        enable: |c| c.check_state_never_written = true,
        fires: "{let count = $state(0)}\n<p>{count}</p>\n",
        at: (1, 6),
        quiet: "{let count = $state(0)}\n<button onclick={() => count++}>{count}</button>\n",
    },
    Row {
        code: "store-in-component",
        enable: |c| c.check_store_in_component = true,
        fires: "<script>\n  import { writable } from 'svelte/store';\n  const n = writable(0);\n</script>\n",
        at: (2, 3),
        quiet: "<script module>\n  import { writable } from 'svelte/store';\n  export const shared = writable(0);\n</script>\n<script>\n  import { onMount } from 'svelte';\n</script>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<script>\n  export let name;\n</script>\n",
        at: (2, 3),
        quiet: "<script module>\n  export let shared = 1;\n</script>\n<script>\n  let { name, children } = $props();\n  export const version = 2;\n  const doubled = $derived(name.length * 2);\n</script>\n<button onclick={go}>go</button>\n{@render children()}\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<script>\n  export var count = 0;\n</script>\n",
        at: (2, 3),
        quiet: "<script>\n  export function count() {}\n</script>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<List><svelte:fragment slot=\"row\">x</svelte:fragment></List>\n",
        at: (1, 7),
        quiet: "<List>{#snippet row()}x{/snippet}</List>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<script>\n  let n = 1;\n  $: doubled = n * 2;\n</script>\n",
        at: (3, 3),
        quiet: "<script>\n  let n = 1;\n  outer: for (;;) { break outer; }\n</script>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<button on:click={go}>go</button>\n",
        at: (1, 9),
        quiet: "<button onclick={go}>go</button>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<div><slot /></div>\n",
        at: (1, 6),
        quiet: "<div>{@render children?.()}</div>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<script>\n  import { createEventDispatcher } from 'svelte';\n</script>\n",
        at: (2, 12),
        quiet: "<script>\n  import { onMount } from 'svelte';\n</script>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<p {...$$restProps}>x</p>\n",
        at: (1, 8),
        quiet: "<p {...rest}>x</p>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<List let:item>{item}</List>\n",
        at: (1, 7),
        quiet: "<List {item}>{item}</List>\n",
    },
    Row {
        code: "svelte-legacy-syntax",
        enable: |c| c.check_svelte_legacy_syntax = true,
        fires: "<svelte:component this={View} />\n",
        at: (1, 1),
        quiet: "<View />\n<svelte:window onkeydown={key} />\n",
    },
    Row {
        code: "raw-html",
        enable: |c| c.check_raw_html = true,
        fires: "<div>{@html marked(text)}</div>\n",
        at: (1, 13),
        quiet: "<div>{marked(text)}{@html '<br>'}{@html `<hr>`}</div>\n",
    },
    Row {
        code: "raw-html",
        enable: |c| c.check_raw_html = true,
        fires: "<div>{@html `<b>${name}</b>`}</div>\n",
        at: (1, 13),
        quiet: "<div>{@html \"<b>name</b>\"}</div>\n",
    },
];

pub(crate) fn each_svelte_check_fires_on_its_pattern_and_not_on_the_near_miss() {
    for row in ROWS {
        let mut config = silent();
        (row.enable)(&mut config);
        assert_eq!(
            raised(row.fires, &config),
            [(row.code, row.at.0, row.at.1)],
            "{} must fire once on:\n{}",
            row.code,
            row.fires
        );
        assert_eq!(
            raised(row.quiet, &config),
            [],
            "{} must stay quiet on:\n{}",
            row.code,
            row.quiet
        );
    }
}

/// Script checks judge every region, each at its place in the component.
pub(crate) fn script_checks_judge_every_region_at_its_component_position() {
    let source = "<script lang=\"ts\">\n  let a: any = 1;\n  console.log(a);\n</script>\n\n\
                  <p title={a ? b : c ? d : e}>{(x as unknown) as Y}</p>\n\
                  {#if a}{JSON.parse(JSON.stringify(a))}{/if}\n";
    let mut config = silent();
    config.check_explicit_any = true;
    config.check_console_log = true;
    config.check_nested_ternary = true;
    config.check_double_assertion = true;
    config.check_json_clone = true;
    assert_eq!(
        raised(source, &config),
        [
            ("explicit-any", 2, 10),
            ("console-log", 3, 3),
            ("nested-ternary", 6, 11),
            ("double-assertion", 6, 31),
            ("json-clone", 7, 9),
        ]
    );
}

/// A template binding, a snippet's parameters, and a `{@const}` parse inside a
/// wrapper the author never wrote, and the wrapper raises nothing.
pub(crate) fn template_wrappers_raise_nothing_of_their_own() {
    let source = "<script>\n  let { items } = $props();\n</script>\n\
                  {#each items as item, index (item.id)}{item}{index}{/each}\n\
                  {#snippet row(a, b, c)}{a}{b}{c}{/snippet}\n\
                  {@const total = items.length}\n";
    let mut config = silent();
    config.check_high_param_count = true;
    config.max_params = 1;
    config.check_long_function_body = true;
    config.max_function_body_lines = 0;
    assert_eq!(raised(source, &config), []);
}

/// Markup the Svelte compiler accepts and the grammar's own scan misreads or
/// has no rule for is read whole, and every region parses as its script: a
/// source whose name ends in `as`, a TypeScript `as const` source, regular
/// expressions, an `{#each}` without an item, attachments, declaration tags, a
/// script's `generics`, and `await` in markup.
pub(crate) fn svelte_markup_the_grammar_misreads_is_read_whole() {
    let source = "<script lang=\"ts\" generics=\"T extends { id: string }\">\n  \
                  let { areas, rates, url, box, tooltip } = $props();\n</script>\n\
                  {#each areas as area}{area}{/each}\n\
                  {#each [1, 2] as const as item}{item}{/each}\n\
                  {#if /^https?:\\/\\//.test(url)}u{/if}\n\
                  {#each { length: 8 }, rank}{rank}{:else}none{/each}\n\
                  {#each rates}x{/each}\n\
                  <div {@attach tooltip}></div>\n\
                  {const area = box.width * box.height}\n\
                  <p>{area}{await load(url)}</p>\n";
    assert_eq!(raised(source, &silent()), []);
}

/// `large-source-file` counts the whole component, not one region.
pub(crate) fn the_file_size_check_counts_the_whole_component() {
    let source = "<script>\n  let a = 1;\n</script>\n<p>{a}</p>\n";
    let mut config = silent();
    config.check_large_source_file = true;
    config.source_file_warn_lines = 4;
    assert_eq!(raised(source, &config), [("large-source-file", 1, 1)]);
}

/// A rune means the same in a `.svelte.ts` module, so the rune checks judge it
/// there; the component checks stay in components.
pub(crate) fn rune_checks_judge_rune_modules_and_component_checks_stay_in_components() {
    let mut config = silent();
    config.check_state_never_written = true;
    config.check_effect_as_derived = true;
    config.check_store_in_component = true;
    config.check_svelte_legacy_syntax = true;
    let module = "let n = $state(0);\nlet m = $state(0);\n$effect(() => { m = n; });\n\
                  import { writable } from 'svelte/store';\nexport let x = 1;\n";
    let found: Vec<_> = analyze_script("a.svelte.ts", module, ScriptDialect::TypeScript, &config)
        .expect("the module parses")
        .iter()
        .map(|v| (v.violation_type.code(), v.line, v.column))
        .collect();
    assert_eq!(
        found,
        [("state-never-written", 1, 5), ("effect-as-derived", 3, 1)]
    );
}

/// Each Svelte check's switch, as `.pedant.toml` spells it.
const SWITCHES: &[&str] = &[
    "check_effect_as_derived",
    "check_state_never_written",
    "check_unbindable_prop_write",
    "check_store_in_component",
    "check_svelte_legacy_syntax",
    "check_raw_html",
];

/// One site of every Svelte check, inside what the default checks allow.
const EVERY_PATTERN: &str = "<script>\n  import { writable } from 'svelte/store';\n  \
    let { open } = $props();\n  let a = $state(1);\n  let b = $state(0);\n  \
    $effect(() => { b = a; });\n  export let legacy;\n</script>\n\
    <button onclick={() => (open = true)}>{@html b}</button>\n";

pub(crate) fn svelte_checks_are_off_by_default_and_switch_on_from_the_config_file() {
    assert_eq!(raised(EVERY_PATTERN, &CheckConfig::default()), []);
    let body: String = SWITCHES
        .iter()
        .map(|key| format!("{key} = true\n"))
        .collect();
    let file: ConfigFile = toml::from_str(&body).expect("the fixture config parses");
    let config = CheckConfig::from_config_file(&file);
    let codes: Vec<_> = raised(EVERY_PATTERN, &config)
        .into_iter()
        .map(|(code, _, _)| code)
        .collect();
    assert_eq!(
        codes,
        [
            "store-in-component",
            "state-never-written",
            "effect-as-derived",
            "svelte-legacy-syntax",
            "unbindable-prop-write",
            "raw-html",
        ]
    );
    let off = "check_raw_html = true\n\n[overrides.\"src/**\"]\ncheck_raw_html = false\n";
    let file: ConfigFile = toml::from_str(off).expect("the fixture config parses");
    let base = CheckConfig::from_config_file(&file);
    let dropped = base
        .resolve_for_path("src/Widget.svelte", Some(&file))
        .expect("the override keeps analysis on");
    assert_eq!(raised(EVERY_PATTERN, &dropped), []);
}

/// Every Svelte check is in the catalog under one category.
pub(crate) fn svelte_checks_are_in_the_catalog() {
    for switch in SWITCHES {
        let code = switch.trim_start_matches("check_").replace('_', "-");
        let info = pedant_core::ALL_CHECKS
            .iter()
            .find(|info| info.code == code)
            .unwrap_or_else(|| panic!("{code} is missing from the catalog"));
        assert_eq!(info.category, "svelte", "{code}");
        assert!(
            pedant_core::lookup_rationale(&code).is_some(),
            "{code} has a rationale"
        );
    }
}

/// A component's facts are in its markup's dialect, which follows the instance
/// script, as each region's own facts are in that region's.
pub(crate) fn component_facts_are_in_the_markup_dialect() {
    let typed = extract_component("<script lang=\"ts\">\n  let a = 1;\n</script>\n<p>{a}</p>\n");
    assert_eq!(
        typed.map(|facts| facts.dialect),
        Ok(ScriptDialect::TypeScript)
    );
    let plain = extract_component("<p>{a}</p>\n");
    assert_eq!(
        plain.map(|facts| facts.dialect),
        Ok(ScriptDialect::JavaScript)
    );
}

/// A component the Svelte grammar cannot read, and a region the script grammar
/// cannot read, are refused at their place in the component.
pub(crate) fn an_unreadable_component_or_region_is_refused_where_it_fails() {
    let config = CheckConfig::default();
    let component = analyze_component("a.svelte", "<div>\n{#if a}\n</p>\n", &config)
        .expect_err("the markup does not parse");
    assert!(
        component.to_string().starts_with("Svelte syntax error at "),
        "{component}"
    );
    let region = analyze_component("a.svelte", "<div>\n  <p>{a +}</p>\n</div>\n", &config)
        .expect_err("the expression does not parse");
    // The missing operand is reported where the expression ends: the `}` that
    // closes it, not the parenthesis the region's wrapper adds after it.
    assert_eq!(
        region,
        ScriptParseError::Syntax {
            dialect: ScriptDialect::JavaScript,
            line: 2,
            column: 10,
        }
    );
}
