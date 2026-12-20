//! What the checks shared with other languages report on Kotlin source.

use pedant_core::check_config::CheckConfig;
use pedant_core::ir::kotlin::KotlinParseError;
use pedant_core::lint::{SourceStyleError, analyze_kotlin, analyze_source_style};
use pedant_core::violation::Violation;

/// Every shared check on, each at a threshold one small source can pass.
fn strict() -> CheckConfig {
    CheckConfig {
        max_depth: 2,
        forbid_else: true,
        else_chain_threshold: 3,
        check_high_param_count: true,
        max_params: 2,
        check_long_function_body: true,
        max_function_body_lines: 4,
        check_high_method_count: true,
        max_methods: 2,
        check_large_source_file: true,
        source_file_warn_lines: 0,
        source_file_deny_lines: 12,
        check_mixed_concerns: true,
        ..CheckConfig::default()
    }
}

/// Each finding's line, column, code, and message.
fn stated(violations: &[Violation]) -> Vec<(usize, usize, &str, &str)> {
    violations
        .iter()
        .map(|found| {
            let code = found.violation_type.code();
            (found.line, found.column, code, &*found.message)
        })
        .collect()
}

/// A source, and the one finding it gives when it gives any.
type Row = (
    &'static str,
    Option<(usize, usize, &'static str, &'static str)>,
);

const CONTROL_FLOW: &[Row] = &[
    (
        "fun f() {\n  for (a in b) { while (c) { try { d() } finally { e() } } }\n}\n",
        Some((2, 30, "max-depth", "nesting depth 3 exceeds limit of 2")),
    ),
    // A lambda adds no level to what it holds.
    (
        "fun f() {\n  for (a in b) { c { while (d) { e() } } }\n}\n",
        None,
    ),
    (
        "fun f() {\n  if (a) { if (b) c() }\n}\n",
        Some((
            2,
            12,
            "nested-if",
            "if nested inside if, consider combining conditions",
        )),
    ),
    ("fun f() {\n  if (a) { c() }\n  if (b) c()\n}\n", None),
    (
        "fun f() {\n  when (a) { 1 -> if (b) c() }\n}\n",
        Some((
            2,
            19,
            "if-in-match",
            "if inside when branch, consider a guard condition",
        )),
    ),
    ("fun f() {\n  when (a) { is B if a.c -> d() }\n}\n", None),
    (
        "fun f() {\n  when (a) { 1 -> when (b) { 2 -> c() } }\n}\n",
        Some((
            2,
            19,
            "nested-match",
            "nested when expression, consider one when over both subjects",
        )),
    ),
    ("fun f() {\n  when { a && b -> c() }\n}\n", None),
    (
        "fun f() {\n  if (a) { when (b) { 1 -> c() } }\n}\n",
        Some((
            2,
            12,
            "match-in-if",
            "when inside if, consider restructuring",
        )),
    ),
];

const SIZE: &[Row] = &[
    (
        "fun f(a: Int, b: Int, c: Int) = a\n",
        Some((
            1,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a data class",
        )),
    ),
    // A primary constructor's parameters declare the type's properties.
    ("class P(val a: Int, val b: Int, val c: Int)\n", None),
    ("context(a: A, b: B)\nfun C.f(d: D, e: E) = d\n", None),
    (
        "fun f() {\n  a()\n  b()\n  c()\n}\n",
        Some((
            1,
            1,
            "long-function-body",
            "`f` body spans 5 lines (limit: 4), extract cohesive sections into helpers",
        )),
    ),
    ("fun f() {\n  a()\n  b()\n}\n", None),
    (
        "val a = 1\n\n\n\n\n\n\n\n\n\n\nval b = 2\n",
        Some((
            1,
            1,
            "large-source-file",
            "file has 12 lines (exceeds denial threshold of 12), split it into focused modules",
        )),
    ),
    ("val a = 1\n\n\n\n\n\n\n\n\n\nval b = 2\n", None),
    (
        "\nclass C { fun a() = 1; fun b() = 2; fun c() = 3 }\n",
        Some((
            2,
            1,
            "high-method-count",
            "`C` has 3 methods (limit: 2), split its responsibilities into focused classes",
        )),
    ),
    (
        "class C : D { fun a() = 1; fun b() = 2; override fun c() = 3 }\n",
        None,
    ),
    (
        "class C(val d: D) { fun a() = 1; fun b() = 2; fun c() = d.c() }\n",
        None,
    ),
];

const CONCERNS: &[Row] = &[
    (
        "\nclass A\nclass B(val c: C)\nclass C\n",
        Some((
            1,
            1,
            "mixed-concerns",
            "disconnected type groups: {A}, {B, C}",
        )),
    ),
    ("class A\nclass B\nfun A.toB() = B()\n", None),
    ("class A\nfun f() {}\n", None),
];

/// Judge `rows` under `config`, where each source gives one finding or none.
fn assert_rows(rows: &[Row], config: &CheckConfig) {
    for (source, expected) in rows {
        let found = analyze_kotlin("a.kt", source, config)
            .unwrap_or_else(|error| panic!("{error}: {source}"));
        let expected: Vec<_> = expected.iter().copied().collect();
        assert_eq!(stated(&found), expected, "{source}");
    }
}

pub(crate) fn shared_checks_judge_kotlin() {
    assert_rows(CONTROL_FLOW, &strict());
    assert_rows(SIZE, &strict());
    assert_rows(CONCERNS, &strict());
}

pub(crate) fn kotlin_else_chains_and_bans_name_when() {
    let source = "fun f() {\n  if (a) b() else if (c) d() else e()\n  if (a) b() else c()\n}\n";
    let found = analyze_kotlin("a.kt", source, &strict()).expect("the source parses");
    let ban = "use when or early return instead of else";
    assert_eq!(
        stated(&found),
        [
            (
                2,
                3,
                "else-chain",
                "if/else chain has 3 branches, consider `when`"
            ),
            (2, 14, "forbidden-else", ban),
            (2, 30, "forbidden-else", ban),
            (3, 14, "forbidden-else", ban),
        ]
    );
}

pub(crate) fn kotlin_forwarders_count_when_configured() {
    let source = "class C(val d: D) { fun a() = 1; fun b() = 2; fun c() = d.c() }\n";
    let config = CheckConfig {
        count_forwarders: true,
        ..strict()
    };
    let found = analyze_kotlin("a.kt", source, &config).expect("the source parses");
    assert_eq!(found[0].violation_type.code(), "high-method-count");
}

/// Violations come back in source order, whichever check found them.
pub(crate) fn kotlin_violations_come_back_in_source_order() {
    let source = "class A\nfun f(a: Int, b: Int, c: Int) {\n  if (a) { if (b) c() }\n}\nclass B\n";
    let found = analyze_kotlin("a.kt", source, &strict()).expect("the source parses");
    let codes: Vec<_> = stated(&found)
        .into_iter()
        .map(|(line, _, code, _)| (line, code))
        .collect();
    assert_eq!(
        codes,
        [
            (1, "mixed-concerns"),
            (2, "high-param-count"),
            (3, "nested-if")
        ]
    );
}

const NESTED_IF: &str = "fun f() {\n  if (a) { if (b) c() }\n}\n";

pub(crate) fn source_style_judges_kotlin_by_its_path() {
    let config = CheckConfig::default();
    for path in ["src/A.kt", "build.gradle.kts", "run.kts"] {
        let judged = analyze_source_style(path, NESTED_IF, &config).expect("Kotlin has style");
        let found = judged.expect("the source parses").violations;
        assert_eq!(found[0].violation_type.code(), "nested-if", "{path}");
        assert_eq!(&*found[0].file_path, path);
    }
    let script = format!("#!/usr/bin/env kotlin\n{NESTED_IF}");
    let judged = analyze_source_style("run", &script, &config).expect("its shebang names Kotlin");
    assert_eq!(judged.expect("the source parses").violations.len(), 1);
    for path in ["a.rs", "a.java", "build.gradle"] {
        assert!(analyze_source_style(path, "", &config).is_none(), "{path}");
    }
}

pub(crate) fn refused_kotlin_source_returns_no_violations() {
    let source = format!("{NESTED_IF}fun g( {{\n");
    let refused = analyze_source_style("a.kt", &source, &CheckConfig::default())
        .expect("Kotlin has style")
        .expect_err("the source does not parse");
    assert!(matches!(
        refused,
        SourceStyleError::Kotlin(KotlinParseError::Syntax { .. })
    ));
    assert_eq!(refused.to_string(), "Kotlin syntax error at 4:1");
}
