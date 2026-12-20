//! What a walk answers about a deeply nested source, and how long it takes.
//!
//! A submodule of `tests/enclosing_unit.rs`, reached through a `#[path]`
//! attribute. A node's context is carried down the walk. A recognizer that
//! climbs to it from each node takes minutes on these sources.

use std::time::{Duration, Instant};

use pedant_syntax::{Location, SyntaxLanguage, tree_sitter::parse_bound};

/// How many declarations hold one another.
const DEPTH: usize = 10_000;

/// Far above what one walk needs, and far below what a climb costs.
const LIMIT: Duration = Duration::from_secs(20);

/// The innermost of `DEPTH` nested declarations is named, in bounded time.
///
/// `open` and `close` are repeated around `innermost`, which states `target`.
#[cfg(any(
    feature = "ts-javascript",
    feature = "ts-typescript",
    feature = "ts-kotlin"
))]
fn assert_nested(
    language: SyntaxLanguage,
    (open, close): (&str, &str),
    innermost: &str,
    target: &str,
) {
    let source = format!("{}{innermost}{}\n", open.repeat(DEPTH), close.repeat(DEPTH));
    assert_named(language, &source, target);
}

/// The unit that holds `target` in a one-line `source` is named for it, in
/// bounded time.
fn assert_named(language: SyntaxLanguage, source: &str, target: &str) {
    let column = source.find(target).expect("the source holds its target") + 1;
    let started = Instant::now();
    let parsed = parse_bound(source, language).expect("the grammar is linked");
    assert!(
        !parsed.has_errors(),
        "{language:?}: the source parses whole"
    );
    let anchor = parsed
        .enclosing_unit_anchor(Location {
            line: 1,
            column: Some(column),
        })
        .expect("the innermost declaration is a unit");
    let elapsed = started.elapsed();
    assert_eq!(anchor.name.as_deref(), Some(target), "{language:?}");
    assert!(elapsed < LIMIT, "{language:?} took {elapsed:?}");
}

#[cfg(feature = "ts-kotlin")]
#[test]
fn nested_kotlin_classes_read_in_bounded_time() {
    assert_nested(
        SyntaxLanguage::Kotlin,
        ("class A{", "}"),
        "fun target() {}",
        "target",
    );
}

#[cfg(feature = "ts-javascript")]
#[test]
fn nested_javascript_classes_read_in_bounded_time() {
    assert_nested(
        SyntaxLanguage::JavaScript,
        ("class A{m(){", "}}"),
        "function target() {}",
        "target",
    );
}

#[cfg(feature = "ts-typescript")]
#[test]
fn nested_typescript_classes_read_in_bounded_time() {
    assert_nested(
        SyntaxLanguage::TypeScript,
        ("class A{m(){", "}}"),
        "function target() {}",
        "target",
    );
}

#[cfg(feature = "ts-go")]
#[test]
fn nested_go_types_and_bindings_read_in_bounded_time() {
    const COPIES: usize = DEPTH * 2;
    let structs = format!(
        "package p; type Target {}int{}\n",
        "struct{ a ".repeat(COPIES),
        " }".repeat(COPIES)
    );
    assert_named(SyntaxLanguage::Go, &structs, "Target");
    let bindings = format!(
        "package p; func target() {{ {}{} }}\n",
        "func(){ x := 1; ".repeat(COPIES),
        "}(); ".repeat(COPIES)
    );
    assert_named(SyntaxLanguage::Go, &bindings, "target");
}
