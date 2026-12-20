//! What a Svelte component's regions are: the code in its scripts and markup,
//! each with the role that decides how it parses, its language, and where it
//! sits in the component.
//!
//! A submodule of `tests/enclosing_unit.rs`, reached through a `#[path]`
//! attribute. Every region is read back through the component source: its span
//! slices the exact text it names, so a span that drifts fails here rather
//! than moving a finding to the wrong column.

use pedant_syntax::Language;
use pedant_syntax::svelte::{
    ComponentError, ComponentPosition, ExpressionSite, RegionRole, TemplateText, component,
};

/// One component holding every markup construct the grammar names.
const COMPONENT: &str = r#"<script module lang="ts">
  export const x = 1;
</script>
<script>
  let { a } = $props();
</script>

<button onclick={() => a++} {...rest} {a} on:click bind:value={a}>{a}</button>
{#if a > 1}y{:else if b}z{/if}
{#each items as item, i (item.id)}<p title="t{item}">{item}</p>{/each}
{#await fetch('/x') then r}{r}{:catch e}{e}{/await}
{#key k}k{/key}
{#snippet row(x, y = 1)}{x}{/snippet}
{@render row(1)}
{@html marked(text)}
{@const z = a + 1}
{@debug a, b}
<slot />
"#;

/// One region as this module compares it: role, language, the text its span
/// names, its line and column, and the code a consumer parses.
type Row = (
    RegionRole,
    Language,
    &'static str,
    usize,
    usize,
    &'static str,
);

pub(super) fn expression(site: ExpressionSite) -> RegionRole {
    RegionRole::Expression(site)
}

pub(super) fn attribute(name: &str) -> RegionRole {
    expression(ExpressionSite::Attribute(name.into()))
}

fn expected_rows() -> Vec<Row> {
    use ExpressionSite as Site;
    use Language::{JavaScript as Js, TypeScript as Ts};
    let module = "\n  export const x = 1;\n";
    let instance = "\n  let { a } = $props();\n";
    vec![
        (RegionRole::ModuleScript, Ts, module, 1, 26, module),
        (RegionRole::InstanceScript, Js, instance, 4, 9, instance),
        (attribute("onclick"), Js, "() => a++", 8, 18, "(() => a++)"),
        (expression(Site::Spread), Js, "rest", 8, 33, "(rest)"),
        (expression(Site::Shorthand), Js, "a", 8, 40, "(a)"),
        (attribute("bind:value"), Js, "a", 8, 64, "(a)"),
        (expression(Site::Text), Js, "a", 8, 68, "(a)"),
        (expression(Site::Condition), Js, "a > 1", 9, 6, "(a > 1)"),
        (expression(Site::Condition), Js, "b", 9, 23, "(b)"),
        (expression(Site::EachSource), Js, "items", 10, 8, "(items)"),
        (RegionRole::Binding, Js, "item, i", 10, 17, "(item, i) => 0"),
        (
            expression(Site::EachKey),
            Js,
            "item.id",
            10,
            26,
            "(item.id)",
        ),
        (attribute("title"), Js, "item", 10, 47, "(item)"),
        (expression(Site::Text), Js, "item", 10, 55, "(item)"),
        (
            expression(Site::Await),
            Js,
            "fetch('/x')",
            11,
            9,
            "(fetch('/x'))",
        ),
        (RegionRole::Binding, Js, "r", 11, 26, "(r) => 0"),
        (expression(Site::Text), Js, "r", 11, 29, "(r)"),
        (RegionRole::Binding, Js, "e", 11, 39, "(e) => 0"),
        (expression(Site::Text), Js, "e", 11, 42, "(e)"),
        (expression(Site::Key), Js, "k", 12, 7, "(k)"),
        (
            RegionRole::Parameters,
            Js,
            "x, y = 1",
            13,
            15,
            "(x, y = 1) => 0",
        ),
        (expression(Site::Text), Js, "x", 13, 26, "(x)"),
        (expression(Site::Render), Js, "row(1)", 14, 10, "(row(1))"),
        (
            expression(Site::Html),
            Js,
            "marked(text)",
            15,
            8,
            "(marked(text))",
        ),
        (
            RegionRole::Declaration,
            Js,
            "z = a + 1",
            16,
            9,
            "const z = a + 1;",
        ),
        (expression(Site::Debug), Js, "a, b", 17, 9, "(a, b)"),
    ]
}

pub(super) fn rows(source: &str) -> Vec<(RegionRole, Language, &str, usize, usize, String)> {
    let parsed = component(source).unwrap();
    parsed
        .regions
        .iter()
        .map(|region| {
            (
                region.role.clone(),
                region.language,
                &source[region.span.clone()],
                region.start.line,
                region.start.column,
                region.code.to_string(),
            )
        })
        .collect()
}

#[test]
fn regions_name_every_markup_construct_in_source_order() {
    let found = rows(COMPONENT);
    let expected = expected_rows();
    assert_eq!(found.len(), expected.len(), "{found:#?}");
    for (found, expected) in found.iter().zip(&expected) {
        assert_eq!(
            (
                &found.0,
                found.1,
                found.2,
                found.3,
                found.4,
                found.5.as_str()
            ),
            (
                &expected.0,
                expected.1,
                expected.2,
                expected.3,
                expected.4,
                expected.5
            )
        );
    }
}

#[test]
fn script_language_follows_lang_and_markup_follows_the_instance_script() {
    let mixed = "<script context=\"module\">\nlet m;\n</script>\n\
                 <script lang=\"typescript\">\nlet i;\n</script>\n{i}\n";
    let languages: Vec<_> = rows(mixed).into_iter().map(|row| (row.0, row.1)).collect();
    assert_eq!(
        languages,
        [
            (RegionRole::ModuleScript, Language::JavaScript),
            (RegionRole::InstanceScript, Language::TypeScript),
            (expression(ExpressionSite::Text), Language::TypeScript),
        ]
    );

    let module_only = "<script module lang=\"ts\">\nlet m;\n</script>\n{m}\n";
    assert_eq!(rows(module_only)[1].1, Language::TypeScript);
    assert_eq!(rows("<p>{m}</p>\n")[0].1, Language::JavaScript);
    assert_eq!(component(mixed).unwrap().markup, Language::TypeScript);
    assert_eq!(component(module_only).unwrap().markup, Language::TypeScript);
    assert_eq!(
        component("<p>{m}</p>\n").unwrap().markup,
        Language::JavaScript
    );
}

#[test]
fn await_and_each_split_only_at_their_own_keywords() {
    let source = "{#await p.then(x) catch e}{/await}\n\
                  {#each rows as { id, then }}{/each}\n\
                  {#each list as [a, b] (key(a))}{/each}\n";
    let found: Vec<_> = rows(source)
        .into_iter()
        .map(|row| (row.0, row.2, row.5))
        .collect();
    assert_eq!(
        found,
        [
            (
                expression(ExpressionSite::Await),
                "p.then(x)",
                "(p.then(x))".to_owned()
            ),
            (RegionRole::Binding, "e", "(e) => 0".to_owned()),
            (
                expression(ExpressionSite::EachSource),
                "rows",
                "(rows)".to_owned()
            ),
            (
                RegionRole::Binding,
                "{ id, then }",
                "({ id, then }) => 0".to_owned()
            ),
            (
                expression(ExpressionSite::EachSource),
                "list",
                "(list)".to_owned()
            ),
            (RegionRole::Binding, "[a, b]", "([a, b]) => 0".to_owned()),
            (
                expression(ExpressionSite::EachKey),
                "key(a)",
                "(key(a))".to_owned()
            ),
        ]
    );
}

#[test]
fn a_position_in_region_code_maps_back_to_the_component() {
    let source = "<div>\n  {count +\n    other}</div>\n";
    let parsed = component(source).unwrap();
    let [region] = &*parsed.regions else {
        panic!("one region: {:?}", parsed.regions);
    };
    // `count` is column 2 of the code `(count +⏎    other)`, after the `(`.
    assert_eq!(
        region.locate(1, 2),
        ComponentPosition { line: 2, column: 4 }
    );
    // `other` is on the code's second line, where no wrapper shifts it.
    assert_eq!(
        region.locate(2, 5),
        ComponentPosition { line: 3, column: 5 }
    );

    let script = "<script>\nlet a;\n</script>\n";
    let parsed = component(script).unwrap();
    assert_eq!(
        parsed.regions[0].locate(2, 5),
        ComponentPosition { line: 2, column: 5 }
    );
}

#[test]
fn directives_elements_and_static_values_are_listed_with_their_positions() {
    let parsed = component(COMPONENT).unwrap();
    let name = |text: &str, line, column| TemplateText {
        text: text.into(),
        position: ComponentPosition { line, column },
    };
    assert_eq!(
        &*parsed.directives,
        [name("on:click", 8, 43), name("bind:value", 8, 52)]
    );
    assert_eq!(
        &*parsed.elements,
        [name("button", 8, 1), name("p", 10, 35), name("slot", 18, 1)]
    );
    assert_eq!(
        &*parsed.values,
        [name("ts", 1, 22), name("t{item}", 10, 45)]
    );
    // A spread whose expression holds a `:` is no directive.
    let spread = component("<p {...(a ? x : y)} on:click>t</p>\n").unwrap();
    assert_eq!(&*spread.directives, [name("on:click", 1, 21)]);
}

#[test]
fn a_component_the_grammar_cannot_read_is_refused() {
    let error = component("<div>\n{#if a}\n</p>\n").unwrap_err();
    let ComponentError::Syntax { line, .. } = error else {
        panic!("a syntax error, not {error:?}");
    };
    assert!(
        (1..=3).contains(&line),
        "the error is inside the source: {line}"
    );
    assert_eq!(
        error.to_string(),
        format!("Svelte syntax error at {line}:{}", error_column(&error))
    );
}

fn error_column(error: &ComponentError) -> usize {
    match error {
        ComponentError::Syntax { column, .. } => *column,
        ComponentError::NoTree => 0,
    }
}

/// An attribute may hold as many expressions as its value has room for, so
/// they share its name.
#[test]
fn the_expressions_of_an_attribute_share_its_name() {
    let read = component("<p title=\"{a} {b}\"></p>\n").expect("the component parses");
    let names: Vec<_> = read
        .regions
        .iter()
        .filter_map(|region| match &region.role {
            RegionRole::Expression(ExpressionSite::Attribute(name)) => Some(name),
            _ => None,
        })
        .collect();
    let [first, second] = names[..] else {
        panic!("two expressions, not {names:?}");
    };
    assert_eq!(&**first, "title");
    assert!(std::sync::Arc::ptr_eq(first, second));
}
