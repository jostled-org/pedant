//! How deep and how long a Svelte component may be, and how long one takes to
//! read or to refuse.
//!
//! A submodule of `tests/enclosing_unit.rs`, reached through a `#[path]`
//! attribute. A component comes from a source pedant does not trust, so its
//! cost follows its size, and one that the grammar loses its place in is
//! refused at that place.

use std::time::{Duration, Instant};

use pedant_syntax::svelte::{ComponentError, component};

/// Far above what one reading needs, and far below what a climb or a rescan
/// of the component at every token costs.
const LIMIT: Duration = Duration::from_secs(20);

/// Each block's expression is placed by what the walk passed, so nested blocks
/// cost one walk.
#[test]
fn nested_blocks_read_in_bounded_time() {
    const DEPTH: usize = 30_000;
    let source = format!(
        "{}{{x}}{}\n",
        "{#each a as b}".repeat(DEPTH),
        "{/each}".repeat(DEPTH)
    );
    let started = Instant::now();
    let read = component(&source).expect("the blocks parse whole");
    let elapsed = started.elapsed();
    assert_eq!(read.regions.len(), DEPTH * 2 + 1);
    assert!(elapsed < LIMIT, "{DEPTH} blocks took {elapsed:?}");
}

/// An `{#each}` without an item is read through text the source does not hold,
/// and each position is mapped back past every one before it.
#[test]
fn many_blocks_without_an_item_read_in_bounded_time() {
    const COPIES: usize = 60_000;
    let source = format!("{}\n", "{#each a}{b}{/each}".repeat(COPIES));
    let started = Instant::now();
    let read = component(&source).expect("the blocks parse whole");
    let elapsed = started.elapsed();
    let last = read.regions.last().expect("a region in every block");
    assert_eq!(source.get(last.span.clone()), Some("b"));
    assert!(elapsed < LIMIT, "{COPIES} blocks took {elapsed:?}");
}

/// The most open elements the grammar keeps track of.
const OPEN_ELEMENTS: usize = 1_019;

/// The grammar loses its place past a fixed number of open elements, and costs
/// a component its length squared from there on. The element that goes too deep
/// is the place the component is refused at.
#[test]
fn elements_nested_past_the_grammar_are_refused_in_bounded_time() {
    let nested = |depth: usize| format!("{}{}\n", "<div>".repeat(depth), "</div>".repeat(depth));
    let read = component(&nested(OPEN_ELEMENTS)).expect("as deep as the grammar reads");
    assert_eq!(read.elements.len(), OPEN_ELEMENTS);

    for depth in [OPEN_ELEMENTS + 1, 100_000] {
        assert_refused(&nested(depth), (1, OPEN_ELEMENTS * "<div>".len() + 1));
    }
}

/// A brace, a comment, or a tag that nothing closes hides no element after it,
/// and is looked past once however many there are.
#[test]
fn elements_after_unclosed_markup_still_nest() {
    let divs = "<div>".repeat(100_000);
    let column = |elements: usize| elements * "<div>".len() + 1;
    for (unclosed, copies, fit) in [
        ("{", 100_000, OPEN_ELEMENTS),
        ("<!--", 100_000, OPEN_ELEMENTS),
        // The first `<div>` ends this tag, and the tag's own element is open.
        ("<a ", 1, OPEN_ELEMENTS),
        ("<a b=\"{", 1, OPEN_ELEMENTS - 1),
        ("<script>", 1, OPEN_ELEMENTS - 1),
    ] {
        let source = format!("{}\n{divs}", unclosed.repeat(copies));
        assert_refused(&source, (2, column(fit)));
    }
}

/// Markup written to be read again from every place in it is read in bounded
/// time.
#[test]
fn markup_that_repeats_its_openings_reads_in_bounded_time() {
    const COPIES: usize = 200_000;
    let blocks = "{#if a}".repeat(COPIES);
    let repeated = [
        // An end tag looks for its element no further than its own block.
        (blocks.as_str(), "</b>", ""),
        // Each start tag spells the end tag it looks for.
        ("", "<script </script ", ""),
        ("", "<script </script ", ">"),
        // Regular expressions with a `/` in a class, in a tag nothing ends.
        ("{", "/[/]", ""),
        // No regular expression ends, in one tag or in the tags after it.
        ("{", "/[", ""),
        ("", "{+\\/}", "{"),
        ("", "{/[)}", "{"),
        // Nothing ends this tag, so the grammar looks for its end from each byte.
        ("{", "a", ""),
        ("{/", "\\/", "["),
    ];
    for (before, one, after) in repeated {
        let source = format!("{before}{}{after}\n", one.repeat(COPIES));
        let started = Instant::now();
        component(&source).expect_err("no component");
        let elapsed = started.elapsed();
        assert!(elapsed < LIMIT, "{one:?} took {elapsed:?}");
    }
}

/// Refused at one place, in bounded time.
fn assert_refused(source: &str, (line, column): (usize, usize)) {
    let started = Instant::now();
    let error = component(source).expect_err("one element too deep");
    let elapsed = started.elapsed();
    assert_eq!(error, ComponentError::Syntax { line, column });
    assert!(elapsed < LIMIT, "{} bytes took {elapsed:?}", source.len());
}

/// Only elements that are open count. Each `one` closes what it opens, in one
/// of the ways the grammar reads, or opens nothing.
#[test]
fn elements_that_close_are_not_nested() {
    let closing = [
        ("", "<p>a</p>\n", ""),
        ("", "<div><span></div>\n", ""),
        ("", "<div></span></div>\n", ""),
        ("<ul>", "<li>a", "</ul>"),
        ("<dl>", "<dt>a<dd>b", "</dl>"),
        ("", "<p>a<div>b</div>\n", ""),
        ("<table>", "<colgroup><col>", "</table>"),
        ("<table>", "<tr><td>a", "</table>"),
        ("<tr>", "<td>a<th>b", "</tr>"),
        ("<div>", "<rb>b<rt>c<rp>d", "</div>"),
        ("<select>", "<optgroup><option>a</option>", "</select>"),
        ("", "<br><img src=x><input />\n", ""),
        ("", "<Panel.Item a={1 > 2} b=\"c{'\\\">'}\" />\n", ""),
        ("", "<Foo a='>' />\n", ""),
        ("", "<!-- <div> -->\n", ""),
        ("", "<!--> <div> -->\n", ""),
        ("", "<p>{#if a}<div></div>{/if}<b></p>\n", ""),
        ("", "<p>{ #if a}<div></div>{ /if}<b></p>\n", ""),
        ("", "{a < b ? '<div>' : `<div>`}\n", ""),
        ("", "{#if a}x{/if}<Foo />\n", ""),
        ("", "<style>/* <div> */</style>\n", ""),
        ("", "<script>\n// {\n</script><Foo />\n", ""),
    ];
    for (before, one, after) in closing {
        let nested = |copies: usize| format!("{before}{}{after}\n", one.repeat(copies));
        for copies in [1, OPEN_ELEMENTS * 2] {
            assert!(component(&nested(copies)).is_ok(), "{copies} of {one:?}");
        }
    }
}

/// A void element ends the paragraph it cannot sit in, as any element does, so
/// one element a copy stays open here and not two.
#[test]
fn a_void_element_ends_a_paragraph() {
    const COPIES: usize = OPEN_ELEMENTS - 1;
    let source = format!(
        "{}{}\n",
        "<p>a<hr><i>".repeat(COPIES),
        "</i>".repeat(COPIES)
    );
    let read = component(&source).expect("as deep as the grammar reads");
    assert_eq!(read.elements.len(), COPIES * 3);
}

/// A name no HTML element has is kept whole beside its element, so it fills
/// what the grammar keeps track of sooner.
#[test]
fn component_names_fill_what_the_grammar_keeps() {
    for (name, deepest) in [("Foo", 203), ("Panel.Item", 84)] {
        let nested = |depth: usize| {
            format!(
                "{}{}\n",
                format!("<{name}>").repeat(depth),
                format!("</{name}>").repeat(depth)
            )
        };
        assert!(
            component(&nested(deepest)).is_ok(),
            "{name} reads {deepest} deep"
        );
        assert_refused(&nested(deepest + 1), (1, deepest * (name.len() + 2) + 1));
    }
}

/// The grammar keeps 255 characters of a name, so three longer ones still fit.
#[test]
fn a_long_name_counts_for_what_the_grammar_keeps() {
    let open = format!("<A{}>", "b".repeat(339));
    let source = format!("<div>{}</div>\n", open.repeat(3));
    let read = component(&source).expect("the grammar reads what nothing closes");
    assert_eq!(read.elements.len(), 4);
}

/// The grammar's scan reads to the end of the component at any token once the
/// parse has lost its place. That rereading is cut short, and the component is
/// refused at a place in it, as any other the grammar cannot read.
#[test]
fn a_component_the_grammar_rereads_is_refused_in_bounded_time() {
    const COPIES: usize = 40_000;
    let source = format!("<p>x</p>\n{}\n", "{:else}".repeat(COPIES));
    let started = Instant::now();
    let error = component(&source).expect_err("an else that continues no block");
    let elapsed = started.elapsed();
    assert!(elapsed < LIMIT, "took {elapsed:?}");
    let ComponentError::Syntax { line, column } = error else {
        panic!("a place in the component, not {error:?}");
    };
    assert_eq!(line, 2);
    assert!((1..=source.len()).contains(&column), "column {column}");
}

/// A component is cut short for what it makes the parser read again, never
/// for its size.
#[test]
fn a_large_component_reads_whole() {
    const COPIES: usize = 20_000;
    let source = format!(
        "<script>\n{}</script>\n{}",
        "  let a = { b: `${1}` };\n".repeat(COPIES),
        "<p title=\"t{a}\">{#if a}é{a}{/if}</p>\n".repeat(COPIES)
    );
    let read = component(&source).expect("a valid component of any size");
    assert_eq!(read.regions.len(), COPIES * 3 + 1);
    assert_eq!(read.elements.len(), COPIES);
}
