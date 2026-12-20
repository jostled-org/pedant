//! What the checks shared with other languages report on Go source.

use pedant_core::check_config::CheckConfig;
use pedant_core::ir::go::GoParseError;
use pedant_core::lint::{SourceStyleError, analyze_go, analyze_source_style};

use crate::source_style::{Row, assert_rows, judged, stated, strict};

const CONTROL_FLOW: &[Row] = &[
    (
        "package a\nfunc f() {\n\tfor x { for range c { select { case <-d: } } }\n}\n",
        Some((3, 24, "max-depth", "nesting depth 3 exceeds limit of 2")),
    ),
    // A function literal adds no level to what it holds.
    (
        "package a\nfunc f() {\n\tfor x { g(func() { for y { } }) }\n}\n",
        None,
    ),
    (
        "package a\nfunc f() {\n\tif x { if y { } }\n}\n",
        Some((
            3,
            9,
            "nested-if",
            "if nested inside if, consider combining conditions",
        )),
    ),
    ("package a\nfunc f() {\n\tif x { }\n\tif y { }\n}\n", None),
    // Go cannot put a condition on a `case`, so these have no other place.
    (
        "package a\nfunc f() {\n\tswitch x { case 1: if y { } }\n}\n",
        None,
    ),
    (
        "package a\nfunc f() {\n\tswitch x.(type) { case int: switch y { } }\n}\n",
        None,
    ),
    ("package a\nfunc f() {\n\tif x { switch y { } }\n}\n", None),
];

/// An `if` inside an `if x { … }`, and whether it is a guard that leaves.
const GUARDS: &[(&str, bool)] = &[
    ("if err != nil { return err }", true),
    ("if err := g(); err != nil { h(); return err }", true),
    ("if nil != s.err { panic(s.err) }", true),
    ("if err != nil { continue }", true),
    ("if err != nil { break }", true),
    ("if err != nil { goto done }", true),
    ("if err != nil { return err } else { h() }", false),
    ("if err != nil { h() }", false),
    ("if err != nil { }", false),
    ("if err == nil { return }", false),
    ("if ok { return }", false),
    ("if err != nil && ok { return err }", false),
    ("if g() != nil { return }", false),
];

const SIZE: &[Row] = &[
    (
        "package a\nfunc f(a, b int, c string) { }\n",
        Some((
            2,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a struct",
        )),
    ),
    (
        "package a\nfunc f(int, string, ...byte) { }\n",
        Some((
            2,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a struct",
        )),
    ),
    // Neither a receiver nor a leading context is a parameter to group.
    (
        "package a\nimport \"context\"\nfunc (s S) f(ctx context.Context, a, b int) { }\n",
        None,
    ),
    (
        "package a\nimport c \"context\"\nfunc f(ctx c.Context, a, b int) { }\n",
        None,
    ),
    (
        "package a\nimport \"context\"\nfunc f(a, b int, ctx context.Context) { }\n",
        Some((
            3,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a struct",
        )),
    ),
    (
        "package a\nimport \"x/context\"\nfunc f(ctx context.Context, a, b int) { }\n",
        Some((
            3,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a struct",
        )),
    ),
    (
        "package a\nfunc f() {\n\tg()\n\tg()\n\tg()\n}\n",
        Some((
            2,
            1,
            "long-function-body",
            "`f` body spans 5 lines (limit: 4), extract cohesive sections into helpers",
        )),
    ),
    ("package a\nfunc f() {\n\tg()\n\tg()\n}\n", None),
    (
        "package a\n\n\n\n\n\n\n\n\n\n\n\n\nvar b = 2\n",
        Some((
            1,
            1,
            "large-source-file",
            "file has 14 lines (exceeds denial threshold of 14), split it into focused modules",
        )),
    ),
    (
        "package a\nfunc (s *S) a() { }\ntype S struct { }\nfunc (s *S) b() { }\nfunc (S) c() { }\n",
        Some((
            3,
            1,
            "high-method-count",
            "`S` has 3 methods (limit: 2), split its responsibilities into focused types",
        )),
    ),
    // The type is in another file, so its first method here stands for it.
    (
        "package a\nfunc (s S[T]) a() { }\nfunc (s S[T]) b() { }\nfunc (s *S[T]) c() { }\n",
        Some((
            2,
            1,
            "high-method-count",
            "`S` has 3 methods (limit: 2), split its responsibilities into focused types",
        )),
    ),
    (
        "package a\nfunc (s S) a() { }\nfunc (s S) b() { }\nfunc (s T) c() { }\n",
        None,
    ),
    // Types that share nothing are the package's to group, not the file's.
    ("package a\ntype A struct { }\ntype B struct { }\n", None),
];

#[test]
fn shared_checks_judge_go() {
    assert_rows("a.go", CONTROL_FLOW, &strict());
    assert_rows("a.go", SIZE, &strict());
}

#[test]
fn a_go_error_guard_is_no_nested_if() {
    for (inner, guards) in GUARDS {
        let source = format!("package a\nfunc f() {{\n\tif x {{ {inner} }}\n}}\n");
        let config = CheckConfig::default();
        let found = judged("a.go", &source, &config).violations;
        let nested = found
            .iter()
            .filter(|violation| violation.violation_type.code() == "nested-if")
            .count();
        assert_eq!(nested, usize::from(!guards), "{inner}");
    }
    let guarded = "package a\nfunc f() {\n\tfor x { for y { if err != nil { return } } }\n}\n";
    let found = judged("a.go", guarded, &strict()).violations;
    assert_eq!(
        stated(&found),
        [(3, 18, "max-depth", "nesting depth 3 exceeds limit of 2")],
        "a guard still counts for depth"
    );
}

#[test]
fn go_else_chains_and_bans_name_switch() {
    let source =
        "package a\nfunc f() {\n\tif x { } else if y { } else { }\n\tif x { } else { }\n}\n";
    let ban = "use switch or early return instead of else";
    assert_eq!(
        stated(&judged("a.go", source, &strict()).violations),
        [
            (
                3,
                2,
                "else-chain",
                "if/else chain has 3 branches, consider `switch`"
            ),
            (3, 11, "forbidden-else", ban),
            (3, 25, "forbidden-else", ban),
            (4, 11, "forbidden-else", ban),
        ]
    );
}

/// What stands where the third of three methods does, and whether it only
/// forwards.
const FORWARDERS: &[(&str, bool)] = &[
    ("func (s S) c(a int) int { return s.x.c(a) }", true),
    ("func (s *S) c() { s.x.c() }", true),
    ("func (s S) c() int { return x.c() }", false),
    ("func (s S) c() int { return s.c() }", false),
    ("func (s S) c() int { return s.x.c() + 1 }", false),
    ("func (s S) c() { s.x.c(); s.x.d() }", false),
];

#[test]
fn go_forwarders_count_when_configured() {
    for (method, forwards) in FORWARDERS {
        let source = format!("package a\nfunc (s S) a() {{ }}\nfunc (s S) b() {{ }}\n{method}\n");
        for count_forwarders in [false, true] {
            let config = CheckConfig {
                count_forwarders,
                ..strict()
            };
            let found = judged("a.go", &source, &config).violations;
            let counted = count_forwarders || !forwards;
            assert_eq!(found.len(), usize::from(counted), "{method}");
        }
    }
}

const NESTED_IF: &str = "package a\nfunc f() { if x { if y { } } }\n";

#[test]
fn source_style_judges_go_by_its_path() {
    let config = CheckConfig::default();
    let found = judged("src/a.go", NESTED_IF, &config).violations;
    assert_eq!(found[0].violation_type.code(), "nested-if");
    assert_eq!(&*found[0].file_path, "src/a.go");
    let direct = analyze_go("src/a.go", NESTED_IF, &config).expect("the source parses");
    assert_eq!(stated(&direct), stated(&found));
}

#[test]
fn refused_go_source_returns_no_violations() {
    let source = format!("{NESTED_IF}func g( {{\n");
    let refused = analyze_source_style("a.go", &source, &CheckConfig::default())
        .expect("Go has style")
        .expect_err("the source does not parse");
    assert!(matches!(
        refused,
        SourceStyleError::Go(GoParseError::Syntax { .. })
    ));
    assert_eq!(refused.to_string(), "Go syntax error at 3:1");
}

#[test]
fn a_generated_go_file_has_no_style() {
    let mark = "// Code generated by x. DO NOT EDIT.\n";
    let config = CheckConfig::default();
    let rows = [
        (format!("{mark}{NESTED_IF}"), 0),
        (format!("// A note.\n\n{mark}\n{NESTED_IF}"), 0),
        (
            format!("//go:build x\r\n{}\r\n{NESTED_IF}", mark.trim_end()),
            0,
        ),
        (format!("{NESTED_IF}{mark}"), 1),
        (format!("// Code generated by x.\n{NESTED_IF}"), 1),
        (format!("// {mark}{NESTED_IF}"), 1),
    ];
    for (source, expected) in rows {
        let analysis = judged("a.go", &source, &config);
        assert_eq!(analysis.violations.len(), expected, "{source}");
        assert_eq!(analysis.fn_fingerprints.len(), expected, "{source}");
    }
}

#[test]
fn go_style_parses_once() {
    crate::source_style::assert_one_parse("go");
}
