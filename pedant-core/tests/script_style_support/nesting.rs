//! What a script walk states about a deeply nested or a wide source, and how
//! long it takes.
//!
//! What holds a node is carried down the walk. A fact that climbs to it from
//! each node, or that scans its siblings, outlasts [`LIMIT`] on these sources.

use std::time::{Duration, Instant};

use pedant_core::ir::script::{
    ScriptBranch, ScriptDialect, ScriptFacts, ScriptSiteKind, extract_script,
};

/// How many constructs hold one another, or sit side by side.
const SIZE: usize = 10_000;

/// Far above what one walk needs, and far below what a climb costs.
const LIMIT: Duration = Duration::from_secs(20);

/// The facts of `source`, stated within [`LIMIT`].
fn timed(what: &str, source: &str) -> ScriptFacts {
    let started = Instant::now();
    let facts = extract_script(source, ScriptDialect::TypeScript)
        .unwrap_or_else(|error| panic!("{what}: {error}"));
    let elapsed = started.elapsed();
    assert!(elapsed < LIMIT, "{what} took {elapsed:?}");
    facts
}

/// The facts of `open` and `close` repeated around `innermost`.
fn nested(open: &str, innermost: &str, close: &str) -> ScriptFacts {
    let source = format!("{}{innermost}{}\n", open.repeat(SIZE), close.repeat(SIZE));
    timed(open, &source)
}

/// How many sites of `kind` the facts hold.
fn count(facts: &ScriptFacts, kind: ScriptSiteKind) -> usize {
    facts.sites.iter().filter(|site| site.kind == kind).count()
}

pub(crate) fn nested_script_control_flow_reads_in_bounded_time() {
    let rows = [
        ("if (a) {", "}", SIZE + 1, Some(ScriptBranch::If)),
        (
            "switch (a) { case 1: ",
            "}",
            SIZE + 1,
            Some(ScriptBranch::Switch),
        ),
        ("for (;;) {", "}", SIZE + 1, None),
        ("while (a) {", "}", SIZE + 1, None),
        ("if (a) {} else ", "", 1, None),
    ];
    for (open, close, depth, branch) in rows {
        let facts = nested(open, "if (z) {}", close);
        let last = facts.control_flow.last().expect("the innermost `if`");
        assert_eq!((last.depth, last.parent_branch), (depth, branch), "{open}");
    }
}

pub(crate) fn nested_script_sites_read_in_bounded_time() {
    let throws = nested("{ throw new E();", "", "}");
    assert_eq!(count(&throws, ScriptSiteKind::ThrowWithoutCause), 0);
    let caught = timed(
        "caught throws",
        &format!(
            "try {{}} catch (e) {{{}{}}}\n",
            "{ throw new E();".repeat(SIZE),
            "}".repeat(SIZE)
        ),
    );
    assert_eq!(count(&caught, ScriptSiteKind::ThrowWithoutCause), SIZE);
    let ternaries = nested("(a ? ", "b", " : c)");
    assert_eq!(count(&ternaries, ScriptSiteKind::TernaryInTernary), 1);
    let assertions = nested("(", "a", " as T)");
    assert_eq!(count(&assertions, ScriptSiteKind::AssertionOfAssertion), 1);
}

pub(crate) fn nested_script_writes_read_in_bounded_time() {
    let writes = timed(
        "nested writes",
        &format!(
            "let {{ x }} = $props();\n{}{}\n",
            "{ let y; x = 1;".repeat(SIZE),
            "}".repeat(SIZE)
        ),
    );
    assert_eq!(count(&writes, ScriptSiteKind::UnbindablePropWrite), SIZE);
}

/// An assignment target that holds functions is no name: each would copy
/// every one inside it.
pub(crate) fn nested_assignment_targets_read_in_bounded_time() {
    let facts = nested("x[function () {", "", "}] = function () {};");
    assert_eq!(facts.functions.len(), 2 * SIZE);
    let assigned = extract_script(
        "a.b = () => 1;\na[`${() => 1}`] = () => 1;\n",
        ScriptDialect::JavaScript,
    )
    .expect("the source parses");
    let names: Vec<_> = assigned.functions.iter().map(|f| &*f.name).collect();
    assert_eq!(names, ["a.b", "<anonymous>", "a[`${() => 1}`]"]);
    let longest = format!("a.{}", "b".repeat(254));
    for (target, name) in [
        (longest.clone(), longest.as_str()),
        (format!("{longest}b"), "<anonymous>"),
    ] {
        let source = format!("{target} = () => 1;\n");
        let facts = extract_script(&source, ScriptDialect::JavaScript).expect("the source parses");
        assert_eq!(&*facts.functions[0].name, name);
    }
}

/// A pattern nested deeper than the stack could follow still binds its name.
pub(crate) fn nested_script_patterns_read_without_the_stack() {
    let depth = 10 * SIZE;
    let source = format!(
        "let {{ x }} = $props();\n{{ let {}x{} = y; x = 1; }}\nx = 2;\n",
        "[".repeat(depth),
        "]".repeat(depth)
    );
    let facts = timed("a nested pattern", &source);
    assert_eq!(count(&facts, ScriptSiteKind::UnbindablePropWrite), 1);
}

/// Comments sit side by side under one node, with no structure between them, so
/// a lookup that counts through its siblings costs their square.
pub(crate) fn script_comment_runs_read_in_bounded_time() {
    let run = "/*a*/".repeat(20 * SIZE);
    let rows = [
        (format!("for (;;) {run} {{ if (z) {{}} }}\n"), 2),
        (format!("for (const x of y) {run} {{ if (z) {{}} }}\n"), 2),
        (format!("{{ {run} if (z) {{}} }}\n"), 1),
        (format!("{run} if (z) {{}}\n"), 1),
    ];
    for (source, depth) in rows {
        let facts = timed(&source[..20], &source);
        let last = facts.control_flow.last().expect("the `if`");
        assert_eq!(last.depth, depth, "{}", &source[..20]);
    }
    let function = timed("parameters", &format!("function f({run} a) {{}}\n"));
    assert_eq!(function.functions[0].param_count, 1);
}

/// Names declared and written side by side cost no more than nested ones.
pub(crate) fn wide_script_declarations_read_in_bounded_time() {
    let names: String = (0..SIZE)
        .map(|index| format!("let a{index} = $state(0);\na{index} = 1;\n"))
        .collect();
    let block = timed("a wide block", &format!("{{ {names} }}\n"));
    assert_eq!(count(&block, ScriptSiteKind::UnwrittenState), 0);
}

/// Each state is looked for among the names written, and none is there.
pub(crate) fn many_states_and_writes_are_judged_in_bounded_time() {
    let states = 8 * SIZE;
    let source: String = (0..states)
        .map(|index| format!("let a{index} = $state(0);\nb{index} = 1;\n"))
        .collect();
    let facts = timed("a wide module", &source);
    assert_eq!(count(&facts, ScriptSiteKind::UnwrittenState), states);
}

/// What held one node is forgotten by the next: a scope, a `catch`, a branch,
/// and an `else if` end where they close.
pub(crate) fn script_context_ends_where_its_node_does() {
    let source = "\
let { p } = $props();
{ let p; p = 1; }
p = 2;
function f(p) { { p = 3; } }
for (const p of q) { p = 4; }
for (p of q) { p = 5; }
try {} catch (p) { p = 6; } finally { p = 7; }
(() => { p = 8; let p; })();
{ let p; { let p; p = 9; } p = 10; }
{ p = 11; }
";
    let facts = extract_script(source, ScriptDialect::JavaScript).expect("the source parses");
    let lines: Vec<_> = facts
        .sites
        .iter()
        .filter(|site| site.kind == ScriptSiteKind::UnbindablePropWrite)
        .map(|site| (site.span.line, site.span.column))
        .collect();
    assert_eq!(lines, [(3, 0), (6, 15), (7, 38), (10, 2)]);

    let source = "\
try { throw new A(); } catch (e) {
  (() => { throw new B(); })();
  if (e) { throw new C(); }
  try {} catch (f) { throw new D(e); }
  throw new E(e);
}
throw new F();
";
    let facts = extract_script(source, ScriptDialect::JavaScript).expect("the source parses");
    let lines: Vec<_> = facts
        .sites
        .iter()
        .filter(|site| site.kind == ScriptSiteKind::ThrowWithoutCause)
        .map(|site| site.span.line)
        .collect();
    assert_eq!(lines, [3, 4]);

    let source = "\
if (a) {} else if (b) { if (c) {} else if (d) { while (e) {} } } else {
  if (f) {}
}
switch (g) { case 1: if (h) {} }
if (i) {}
";
    let facts = extract_script(source, ScriptDialect::JavaScript).expect("the source parses");
    let flow: Vec<_> = facts
        .control_flow
        .iter()
        .map(|cf| (cf.depth, cf.parent_branch, cf.chain_len))
        .collect();
    let (inside_if, inside_switch) = (Some(ScriptBranch::If), Some(ScriptBranch::Switch));
    assert_eq!(
        flow,
        [
            (1, None, Some(3)),
            (1, None, None),
            (2, inside_if, Some(2)),
            (2, inside_if, None),
            (3, inside_if, None),
            (2, inside_if, None),
            (1, None, None),
            (2, inside_switch, None),
            (1, None, None),
        ]
    );
}
