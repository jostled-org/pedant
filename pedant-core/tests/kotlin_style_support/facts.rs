//! The facts one walk extracts from a Kotlin source: control flow in Rust's
//! vocabulary, and callables.

use pedant_core::ir::kotlin::{
    CatchClause, CaughtType, KotlinFacts, KotlinParseError, KotlinSiteKind, extract_kotlin,
};
use pedant_core::ir::{BranchContext, ControlFlowKind, IrSpan};

/// One construct: its line, column, kind, depth, and enclosing branch.
type Nested = (usize, usize, ControlFlowKind, usize, Option<BranchContext>);

const IN_IF: Option<BranchContext> = Some(BranchContext::If);
const IN_WHEN: Option<BranchContext> = Some(BranchContext::Match);

/// The facts of a source that must parse.
pub(crate) fn facts(source: &str) -> KotlinFacts {
    extract_kotlin(source).unwrap_or_else(|error| panic!("{error}: {source}"))
}

/// Each construct of `source`, in source order.
fn nesting(source: &str) -> Vec<Nested> {
    facts(source)
        .control_flow
        .iter()
        .map(|flow| {
            let IrSpan { line, column } = flow.span;
            (line, column, flow.kind, flow.depth, flow.parent_branch)
        })
        .collect()
}

pub(crate) fn kotlin_control_flow_uses_the_rust_vocabulary() {
    use ControlFlowKind::{ForLoop, If, Match, Try, WhileLoop};
    let source = "\
fun f(a: Int) {
    if (a > 1) {
        when (a) {
            2 -> if (b) c()
            3 -> when { d -> e() }
        }
    }
    for (i in if (a) b else c) {
        while (d) { if (e) f() }
    }
    do {
        try { if (a) b() } catch (e: E) { when (e) { else -> g() } }
    } while (if (h) i else j)
}
";
    assert_eq!(
        nesting(source),
        [
            (2, 4, If, 1, None),
            (3, 8, Match, 2, IN_IF),
            (4, 17, If, 3, IN_WHEN),
            (5, 17, Match, 3, IN_WHEN),
            (8, 4, ForLoop, 1, None),
            // An iterator runs once, before the loop it feeds.
            (8, 14, If, 1, None),
            (9, 8, WhileLoop, 2, None),
            (9, 20, If, 3, None),
            (11, 4, WhileLoop, 1, None),
            (12, 8, Try, 2, None),
            (12, 14, If, 3, None),
            (12, 42, Match, 3, None),
            (13, 13, If, 2, None),
        ]
    );
}

/// A lambda, an anonymous function, and an object literal are values, so what
/// they hold sits at the level of what holds them.
pub(crate) fn kotlin_function_values_add_no_level() {
    use ControlFlowKind::If;
    let source = "\
fun f() {
    xs.forEach { x -> if (x) y() }
    val g = fun(a: Int) { if (a) b() }
    val o = object : T { override fun h() { if (c) d() } }
    if (e) { xs.map { if (it) z() } }
    fun local() { if (k) l() }
}
";
    assert_eq!(
        nesting(source),
        [
            (2, 22, If, 1, None),
            (3, 26, If, 1, None),
            (4, 44, If, 1, None),
            (5, 4, If, 1, None),
            (5, 22, If, 2, IN_IF),
            (6, 18, If, 1, None),
        ]
    );
}

pub(crate) fn kotlin_else_if_sits_at_its_chain_head() {
    let source = "\
fun f() {
    when (w) {
        1 -> if (a) b() else if (c) { d() } else /* why */ if (e) g() else h()
    }
    if (a) { if (b) c() } else { if (d) e() else f() }
    if (a) if (b) c() else d()
    if (a) b()
}
";
    let flow: Vec<_> = facts(source)
        .control_flow
        .iter()
        .filter(|flow| flow.kind == ControlFlowKind::If)
        .map(|flow| {
            let written = flow
                .else_info
                .as_ref()
                .map(|info| (info.chain_len, info.span.map(|span| span.column)));
            (flow.span.line, flow.depth, flow.parent_branch, written)
        })
        .collect();
    assert_eq!(
        flow,
        [
            (3, 2, IN_WHEN, Some((Some(4), Some(24)))),
            (3, 2, IN_WHEN, Some((None, Some(44)))),
            (3, 2, IN_WHEN, Some((None, Some(70)))),
            (5, 1, None, Some((Some(2), Some(26)))),
            (5, 2, IN_IF, None),
            (5, 2, IN_IF, Some((Some(2), Some(44)))),
            // The `else` belongs to the nearest `if`, which is the inner one.
            (6, 1, None, None),
            (6, 2, IN_IF, Some((Some(2), Some(22)))),
            (7, 1, None, None),
        ]
    );
}

pub(crate) fn kotlin_control_flow_names_its_function_and_loops() {
    let source = "\
val top = if (a) b else c
fun f() {
    while (a) { for (b in c) { if (d) e() } }
    fun g() { if (h) i() }
    if (j) k()
    do { if (l) m() } while (n)
}
";
    let flow: Vec<_> = facts(source)
        .control_flow
        .iter()
        .map(|flow| (flow.span.line, flow.containing_fn, flow.loop_depth))
        .collect();
    assert_eq!(
        flow,
        [
            (1, None, 0),
            (3, Some(0), 0),
            (3, Some(0), 1),
            (3, Some(0), 2),
            (4, Some(1), 0),
            (5, Some(0), 0),
            (6, Some(0), 0),
            (6, Some(0), 1),
        ]
    );
}

pub(crate) fn kotlin_callables_carry_name_span_params_and_body_lines() {
    let source = "\
class C(val a: Int, b: Int, c: Int) {
    constructor(a: Int, b: Int) : this(a, b, 0) {
        go()
    }
    constructor(a: Int) : this(a, 0)
    var size: Int = 0
        get() = field
        private set
        set(value) {
            field = value
        }
}
context(log: Logger)
fun Foo.ext(a: Int = 1, vararg b: String, @Keep c: () -> Unit): Int =
    a
fun block() {

    // counted
    go()
}
interface I { fun signature(a: Int, b: Int); @get:Keep val p: Int get }
val fn = fun(a: Int, b: Int): Int { return a }
val lambda = { a: Int, b: Int, c: Int -> a }
";
    let found = facts(source);
    let callables: Vec<_> = found
        .callables
        .iter()
        .map(|callable| {
            (
                &*callable.name,
                callable.span.line,
                callable.span.column,
                callable.param_count,
                callable.body_line_count,
                callable.states_result,
            )
        })
        .collect();
    // A constructor's `: this(…)` delegates; it states no result.
    assert_eq!(
        callables,
        [
            ("constructor", 2, 4, 2, 3, false),
            ("constructor", 5, 4, 1, 0, false),
            ("get", 7, 8, 0, 1, false),
            ("set", 9, 8, 1, 3, false),
            ("ext", 13, 0, 3, 1, true),
            ("block", 16, 0, 0, 5, false),
            ("signature", 21, 14, 2, 0, false),
            ("<anonymous>", 22, 9, 2, 1, true),
        ]
    );
    assert_eq!(found.line_count, 23);

    // An expression body starts at its expression, not at what precedes it.
    let commented = facts("fun f() = /* why\n\n*/ a(\n)\n");
    assert_eq!(commented.callables[0].body_line_count, 2);
}

pub(crate) fn kotlin_error_tree_refuses_with_its_position() {
    let rows = [
        // An `ERROR` node.
        ("fun ok() {}\n  fun f( {\n", 2, 3),
        // A `MISSING` node.
        ("val a = 1\nclass A { fun f( }\n", 2, 17),
    ];
    for (source, line, column) in rows {
        let refused = extract_kotlin(source).expect_err("the source does not parse");
        assert_eq!(
            refused,
            KotlinParseError::Syntax { line, column },
            "{source}"
        );
        assert_eq!(
            refused.to_string(),
            format!("Kotlin syntax error at {line}:{column}")
        );
    }
}

/// Each site of `source`: its line, column, kind, and the spelling it names.
fn sites(source: &str) -> Vec<(usize, usize, KotlinSiteKind, Box<str>)> {
    facts(source)
        .sites
        .into_iter()
        .map(|site| (site.span.line, site.span.column, site.kind, site.detail))
        .collect()
}

/// Every kind of site, at its own start and under its own name.
pub(crate) fn kotlin_sites_carry_kind_span_and_detail() {
    use KotlinSiteKind as Kind;
    let source = "\
data class M(var n: Int)
class C {
    lateinit var a: A
    val b = mutableListOf<Int>()
    fun c(): Pair<Int, Int> = d
}
suspend fun f() {
    val x = y!!
    runCatching { g() }
    GlobalScope.launch { h() }
    runBlocking { i() }
    withContext(Dispatchers.IO) { j() }
    k.let { l -> l.also { m() } }
    try { n() } catch (e: IOException) { throw P(\"q\") }
}
";
    let clause = CatchClause {
        caught: CaughtType::Other,
        in_suspend: true,
        after_cancellation: false,
        is_empty: false,
        throws: true,
        ensures_active: false,
    };
    let call = Kind::RunBlockingCall {
        outside_functions: false,
    };
    let expected = [
        (1, 13, Kind::MutableDataClassProperty, "n"),
        (3, 4, Kind::UnannotatedLateinit, "a"),
        (4, 4, Kind::ExposedMutableProperty, "b"),
        (5, 4, Kind::TupleDeclaration, "c"),
        (8, 12, Kind::NotNullAssertion, "!!"),
        (9, 4, Kind::SuspendedRunCatching, "runCatching"),
        (10, 4, Kind::UnownedScope, "GlobalScope"),
        (11, 4, call, "runBlocking"),
        (12, 16, Kind::DispatcherReference, "Dispatchers.IO"),
        (13, 4, Kind::NestedScopeFunctions, "let"),
        (14, 16, Kind::CatchClause(clause), "IOException"),
        (14, 41, Kind::ThrowWithoutCause, "P"),
    ]
    .map(|(line, column, kind, detail)| (line, column, kind, Box::from(detail)));
    assert_eq!(sites(source), expected);

    let extensions = "\nfun String.a() = 1\nfun String.b() = 2\n";
    assert_eq!(
        sites(extensions),
        [(1, 0, Kind::OnlyExtensions, Box::from("String"))]
    );
}
