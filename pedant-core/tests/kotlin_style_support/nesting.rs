//! What a Kotlin walk states about a deeply nested or a wide source, and how
//! long it takes.
//!
//! What holds a node is carried down the walk. A fact that climbs to it from
//! each node, or that scans its siblings, outlasts [`LIMIT`] on these sources.

use std::time::{Duration, Instant};

use pedant_core::ir::BranchContext;
use pedant_core::ir::kotlin::{KotlinFacts, KotlinSiteKind, extract_kotlin};

/// How many constructs hold one another, or sit side by side.
const SIZE: usize = 10_000;

/// Far above what one walk needs, and far below what a climb costs.
const LIMIT: Duration = Duration::from_secs(20);

/// The facts of `source`, stated within [`LIMIT`].
fn timed(what: &str, source: &str) -> KotlinFacts {
    let started = Instant::now();
    let facts = extract_kotlin(source).unwrap_or_else(|error| panic!("{what}: {error}"));
    let elapsed = started.elapsed();
    assert!(elapsed < LIMIT, "{what} took {elapsed:?}");
    facts
}

pub(crate) fn nested_kotlin_control_flow_reads_in_bounded_time() {
    let in_if = Some(BranchContext::If);
    let in_when = Some(BranchContext::Match);
    let rows = [
        ("if (a) {", "}", SIZE + 1, in_if),
        ("when (a) { b -> ", "}", SIZE + 1, in_when),
        ("for (a in b) {", "}", SIZE + 1, None),
        ("while (a) {", "}", SIZE + 1, None),
        ("try {", "} finally {}", SIZE + 1, None),
        ("a {", "}", 1, None),
        ("if (a) {} else ", "", 1, None),
    ];
    for (open, close, depth, branch) in rows {
        let source = format!(
            "fun f() {{ {}if (z) {{}}{} }}\n",
            open.repeat(SIZE),
            close.repeat(SIZE)
        );
        let facts = timed(open, &source);
        let last = facts.control_flow.last().expect("the innermost `if`");
        assert_eq!((last.depth, last.parent_branch), (depth, branch), "{open}");
    }
}

/// Comments sit side by side under one node, with no structure between them, so
/// a lookup that counts through its siblings costs their square.
pub(crate) fn kotlin_comment_runs_read_in_bounded_time() {
    let run = "/*a*/".repeat(20 * SIZE);
    let rows = [
        (
            format!("fun f() {{ for (a in b) {run} {{ if (z) {{}} }} }}\n"),
            2,
        ),
        (format!("fun f() {{ {run} if (z) {{}} }}\n"), 1),
        (
            format!("fun f() {{ if (z) {{}} else {run} if (y) {{}} }}\n"),
            1,
        ),
    ];
    for (source, depth) in rows {
        let facts = timed(&source[..24], &source);
        let last = facts.control_flow.last().expect("the `if`");
        assert_eq!(last.depth, depth, "{}", &source[..24]);
    }
    let function = timed("parameters", &format!("fun f({run} a: Int) {{}}\n"));
    assert_eq!(function.callables[0].param_count, 1);
}

/// Members, properties, and types side by side cost no more than nested ones.
pub(crate) fn wide_kotlin_declarations_read_in_bounded_time() {
    let members: String = (0..SIZE)
        .map(|index| {
            format!("    val p{index}: T{index}? = null\n    fun f{index}() = p{index}.f()\n")
        })
        .collect();
    let types: String = (0..SIZE).map(|index| format!("class T{index}\n")).collect();
    let facts = timed(
        "a wide file",
        &format!("class Wide {{\n{members}}}\n{types}"),
    );
    assert_eq!(facts.types[0].method_count, SIZE);
    assert_eq!(facts.types[0].forwarder_count, SIZE);
    assert_eq!(facts.type_graph.edges.len(), SIZE);
    let nested = format!("{}{}\n", "class A {\n".repeat(SIZE), "}\n".repeat(SIZE));
    assert_eq!(timed("nested classes", &nested).types.len(), SIZE);
}

/// What a clause holds, and which scope function is outermost, is settled
/// without a climb from each site.
pub(crate) fn nested_and_wide_kotlin_sites_read_in_bounded_time() {
    let rows = [
        ("try { a() } catch (e: E) { ", "}", "throw e", SIZE, SIZE),
        ("a.let { ", "}", "b()", SIZE, 1),
        ("a!!.let(b(", "))", "c", SIZE, SIZE),
        (
            "object : O { fun f() { try {} catch (e: E) { throw X(",
            ") } } }",
            "e",
            SIZE / 2,
            SIZE - 1,
        ),
    ];
    for (open, close, innermost, size, count) in rows {
        let (open_all, close_all) = (open.repeat(size), close.repeat(size));
        let source = format!("fun f() {{ {open_all}{innermost}{close_all} }}\n");
        assert_eq!(timed(open, &source).sites.len(), count, "{open}");
    }
    let clauses = "catch (e: E) { throw e } ".repeat(SIZE);
    let facts = timed("a wide try", &format!("fun f() {{ try {{}} {clauses}}}\n"));
    assert!(facts.sites.iter().all(|site| matches!(
        site.kind,
        KotlinSiteKind::CatchClause(clause) if clause.throws
    )));
    let sum = " + b".repeat(2 * SIZE);
    let facts = timed(
        "a sum",
        &format!("fun f() {{ try {{}} catch (e: E) {{ throw X(a{sum}) }} }}\n"),
    );
    assert_eq!(facts.sites.len(), 2);
    let names: String = (0..SIZE)
        .map(|index| format!("val g{index} = e; "))
        .collect();
    let facts = timed(
        "many names",
        &format!("fun f() {{ try {{}} catch (e: E) {{ {names}throw X(g0) }} }}\n"),
    );
    assert_eq!(facts.sites.len(), 1);
    let chain = ".let { b() }".repeat(SIZE);
    let facts = timed("a chain", &format!("fun f() {{ throw a{chain} }}\n"));
    assert_eq!(facts.sites.len(), 0);
}

/// A value looks out through the clauses, the lambdas, and the names around it.
/// Each lookup has a limit, so that nesting cannot make the walk slow.
pub(crate) fn a_kotlin_lookup_ends_within_a_fixed_number_of_levels() {
    let rows = [
        ["var g = b; ", "try {} catch (h: H) { ", "g = e", " }", ""],
        ["val g = run { ", "b { ", "return@run e", " }", " }"],
        [
            "val g = run { ",
            "val h = if (b) { ",
            "return@run e",
            " } else c",
            " }",
        ],
    ];
    for [start, open, innermost, close, end] in rows {
        for (levels, dropped) in [(10, 0), (100, 1)] {
            let (open_all, close_all) = (open.repeat(levels), close.repeat(levels));
            let value = format!("{start}{open_all}{innermost}{close_all}{end}");
            let source = format!("fun f() {{ try {{}} catch (e: E) {{ {value}; throw X(g) }} }}\n");
            let facts = timed(open, &source);
            let throws = facts
                .sites
                .iter()
                .filter(|site| site.kind == KotlinSiteKind::ThrowWithoutCause);
            assert_eq!(throws.count(), dropped, "{open} {levels}");
        }
    }
}
