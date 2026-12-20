//! What the grammar view makes of markup the Svelte grammar's own scan
//! misreads or has no rule for: regular expressions, `{#each}` sources and
//! separators, Svelte 5 forms, and positions after an inserted `as`.
//!
//! A submodule of `tests/enclosing_unit.rs`, reached through a `#[path]`
//! attribute, beside `svelte.rs`, whose readers it shares.

use pedant_syntax::svelte::{
    ComponentError, ComponentPosition, ExpressionSite, RegionRole, TemplateText, component,
};

use super::svelte::{attribute, expression, rows};

/// Constructs the Svelte compiler accepts that hold an `as` or a `/` the
/// grammar's own scan misreads: a source whose name ends in `as`, a
/// TypeScript `as const` source, and a regular expression literal.
#[test]
fn each_sources_and_conditions_keep_as_and_regular_expressions_whole() {
    let source = "<script lang=\"ts\">\nlet areas = [];\n</script>\n\
                  {#each areas as area}{area}{/each}\n\
                  {#each [1, 2] as const as item}{item}{/each}\n\
                  {#if /^https?:\\/\\//.test(url)}u{/if}\n";
    let found: Vec<_> = rows(source)
        .into_iter()
        .skip(1)
        .map(|row| (row.0, row.2, row.3, row.4))
        .collect();
    assert_eq!(
        found,
        [
            (expression(ExpressionSite::EachSource), "areas", 4, 8),
            (RegionRole::Binding, "area", 4, 17),
            (expression(ExpressionSite::Text), "area", 4, 23),
            (
                expression(ExpressionSite::EachSource),
                "[1, 2] as const",
                5,
                8
            ),
            (RegionRole::Binding, "item", 5, 27),
            (expression(ExpressionSite::Text), "item", 5, 33),
            (
                expression(ExpressionSite::Condition),
                "/^https?:\\/\\//.test(url)",
                6,
                6
            ),
        ]
    );
}

/// A regular expression may hold a quote, a brace, a parenthesis, `//`, or a
/// block keyword in any markup tag, and a division is not one. A comment, a
/// style, and a string are skipped whole, so a brace inside one opens no tag.
#[test]
fn regular_expressions_and_divisions_keep_every_tag_whole() {
    use ExpressionSite as Site;
    let source = r#"{a / b}{c / d}
{@html /['"{}]/.source}
<a title={/https?:\/\//.source}>t</a>
{#await load(/' then /) then r}{/await}
{#each xs as x (key(/\)/))}{/each}
{`${/['}]/.source}`}
{#if a}1{:else if /'/.test(y)}2{/if}
{#snippet row(re = /\)/)}{re}{/snippet}
<!-- { -->
{#key /'/}k{/key}
{f(x) / 2}{a++ / 2}{b / c}{obj.in / 2}{d / e}
{@html /[/'{]/.source}
{`\`${/'/.source}`}
{'\'{'}{#key /'/}k{/key}
<style>/* { */</style>
{#key /'/}k{/key}
<style-guide>{#key /'/}k{/key}</style-guide>
{/* ' */ /'/.test(a)}
{a // '
}{#key /'/}k{/key}
"#;
    let found: Vec<_> = rows(source).into_iter().map(|row| (row.0, row.2)).collect();
    let key = (expression(Site::Key), "/'/");
    let text = |code| (expression(Site::Text), code);
    assert_eq!(
        found,
        [
            text("a / b"),
            text("c / d"),
            (expression(Site::Html), r#"/['"{}]/.source"#),
            (attribute("title"), r"/https?:\/\//.source"),
            (expression(Site::Await), "load(/' then /)"),
            (RegionRole::Binding, "r"),
            (expression(Site::EachSource), "xs"),
            (RegionRole::Binding, "x"),
            (expression(Site::EachKey), r"key(/\)/)"),
            text("`${/['}]/.source}`"),
            (expression(Site::Condition), "a"),
            (expression(Site::Condition), "/'/.test(y)"),
            (RegionRole::Parameters, r"re = /\)/"),
            text("re"),
            key.clone(),
            text("f(x) / 2"),
            text("a++ / 2"),
            text("b / c"),
            text("obj.in / 2"),
            text("d / e"),
            (expression(Site::Html), "/[/'{]/.source"),
            text(r"`\`${/'/.source}`"),
            text(r"'\'{'"),
            key.clone(),
            key.clone(),
            key.clone(),
            text("/* ' */ /'/.test(a)"),
            text("a // '"),
            key,
        ]
    );
}

/// After each keyword that can precede an operand, a `/` opens a regular
/// expression, here one holding a quote and a brace.
#[test]
fn a_slash_after_an_operator_keyword_opens_a_regular_expression() {
    let keywords = [
        "await",
        "case",
        "delete",
        "do",
        "else",
        "if",
        "in",
        "instanceof",
        "new",
        "of",
        "return",
        "throw",
        "typeof",
        "void",
        "yield",
    ];
    for keyword in keywords {
        let body = format!("() => {{ {keyword} /'}}/; }}");
        let source = format!("<p>{{{body}}}</p>\n");
        let found: Vec<_> = rows(&source)
            .into_iter()
            .map(|row| row.2.to_owned())
            .collect();
        assert_eq!(found, [body], "{keyword}");
    }
}

/// A keyword, a separator, or an index comma inside brackets is not the
/// tag's own.
#[test]
fn split_points_sit_at_the_top_level() {
    let source = "<script lang=\"ts\"></script>\n\
                  {#await load({ then: 1 }) then r}{/await}\n\
                  {#each rows as row (row.id as string)}{/each}\n\
                  {#each pairs(a, b)}x{/each}\n";
    let found: Vec<_> = rows(source)
        .into_iter()
        .skip(1)
        .map(|row| (row.0, row.2))
        .collect();
    assert_eq!(
        found,
        [
            (expression(ExpressionSite::Await), "load({ then: 1 })"),
            (RegionRole::Binding, "r"),
            (expression(ExpressionSite::EachSource), "rows"),
            (RegionRole::Binding, "row"),
            (expression(ExpressionSite::EachKey), "row.id as string"),
            (expression(ExpressionSite::EachSource), "pairs(a, b)"),
        ]
    );
}

/// The `{#each}` separator is the last top-level `as` after an operand, so an
/// index or a binding named `as` is not it.
#[test]
fn an_index_or_a_binding_named_as_is_not_the_separator() {
    let source = "{#each items as item, as}{as}{/each}\n{#each items as as}{as}{/each}\n";
    let found: Vec<_> = rows(source).into_iter().map(|row| (row.0, row.2)).collect();
    assert_eq!(
        found,
        [
            (expression(ExpressionSite::EachSource), "items"),
            (RegionRole::Binding, "item, as"),
            (expression(ExpressionSite::Text), "as"),
            (expression(ExpressionSite::EachSource), "items"),
            (RegionRole::Binding, "as"),
            (expression(ExpressionSite::Text), "as"),
        ]
    );
}

/// Svelte 5 forms the grammar has no rule for: an `{#each}` with no item, an
/// attachment, a declaration tag, a script's `generics`, and an `await` in
/// markup. A name that only starts with `let` or `const` stays an expression.
#[test]
fn svelte_5_forms_the_grammar_lacks_read_as_their_regions() {
    use ExpressionSite as Site;
    let source = r#"<script lang="ts" generics="K extends Map<A, B>, T extends { id: K }">
let n = 1;
</script>
{#each { length: 8 }, rank}{rank}{:else}none{/each}
{#each areas}x{/each}
<div {@attach tooltip} {@attach enabled && focus}></div>
<Button {@attach tooltip(content)} />
{const area = box.width * box.height}
{let name = $state(user.name)}
<p>{await add(a, b)}</p>
<p>{letter}{constant}</p>
"#;
    let found = rows(source);
    let placed: Vec<_> = found
        .iter()
        .skip(1)
        .map(|row| (row.0.clone(), row.2, row.3, row.4))
        .collect();
    assert_eq!(
        placed,
        [
            (expression(Site::EachSource), "{ length: 8 }", 4, 8),
            (RegionRole::Binding, "rank", 4, 23),
            (expression(Site::Text), "rank", 4, 29),
            (expression(Site::EachSource), "areas", 5, 8),
            (expression(Site::Attach), "tooltip", 6, 15),
            (expression(Site::Attach), "enabled && focus", 6, 33),
            (expression(Site::Attach), "tooltip(content)", 7, 18),
            (
                RegionRole::DeclarationTag,
                "const area = box.width * box.height",
                8,
                2
            ),
            (
                RegionRole::DeclarationTag,
                "let name = $state(user.name)",
                9,
                2
            ),
            (expression(Site::Text), "await add(a, b)", 10, 5),
            (expression(Site::Text), "letter", 11, 5),
            (expression(Site::Text), "constant", 11, 13),
        ]
    );
    let code = |text: &str| {
        found
            .iter()
            .find(|row| row.2 == text)
            .map(|row| row.5.clone())
    };
    assert_eq!(code("rank").as_deref(), Some("(rank) => 0"));
    assert_eq!(code("tooltip").as_deref(), Some("(tooltip)"));
    assert_eq!(
        code("let name = $state(user.name)").as_deref(),
        Some("let name = $state(user.name);")
    );
}

/// The view inserts an `as` into an `{#each}` without an item; an element or
/// an error after it on the same line keeps its column in the component.
#[test]
fn positions_after_an_inserted_as_keep_their_component_columns() {
    let parsed = component("{#each items}<p>x</p>{/each}\n").unwrap();
    assert_eq!(
        &*parsed.elements,
        [TemplateText {
            text: "p".into(),
            position: ComponentPosition {
                line: 1,
                column: 14
            },
        }]
    );
    let error = component("{#each items}{#if a}</div>{/if}{/each}\n").unwrap_err();
    assert_eq!(
        error,
        ComponentError::Syntax {
            line: 1,
            column: 21
        }
    );
    let error = component("{#each items, i}{#if a}</div>{/if}{/each}\n").unwrap_err();
    assert_eq!(
        error,
        ComponentError::Syntax {
            line: 1,
            column: 24
        }
    );
}

/// The code of each region of `source`, as a parser reads it.
fn codes(source: &str) -> Vec<String> {
    let read = component(source).expect("the component parses");
    read.regions
        .iter()
        .map(|region| region.code.to_string())
        .collect()
}

/// A `/` after a TypeScript `!` divides, so it hides nothing to its right. A
/// `/` after a `!` that negates starts a regular expression.
#[test]
fn a_division_after_a_non_null_operand_hides_nothing() {
    for (source, code) in [
        ("<p>{total! / count}</p>\n", "(total! / count)"),
        ("<p>{!/[}]/.test(a)}</p>\n", "(!/[}]/.test(a))"),
        ("<p>{a != /[}]/}</p>\n", "(a != /[}]/)"),
    ] {
        assert_eq!(codes(source), [code]);
    }
}

/// No regular expression goes past the end of its line, not even after a `\`,
/// so a `/` that only looks like the start of one hides no later line.
#[test]
fn a_regular_expression_ends_on_its_line() {
    for line in ["{+/c}", "{+/c} C:\\"] {
        let source = format!("{line}\n<i>/</i>{{d}}\n");
        assert_eq!(codes(&source), ["(+/c)", "(d)"], "{line:?}");
    }
}

/// Whitespace may come before the `#`, `/`, or `@` of a tag.
#[test]
fn a_tag_may_start_with_whitespace() {
    assert_eq!(codes("{ #if a}{b}{ /if}<p>/</p>\n"), ["(a)", "(b)"]);
    assert_eq!(codes("{ #each areas}{b}{ /each}\n"), ["(areas)", "(b)"]);
    assert_eq!(codes("<p { @attach f}></p>\n"), ["(f)"]);
}
