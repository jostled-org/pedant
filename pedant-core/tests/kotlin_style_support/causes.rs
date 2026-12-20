//! Whether a `throw` in a `catch` clause passes on what the clause caught.

use crate::kotlin_idioms::raised;

/// Throws that make text of the caught exception, or only ask about it.
const CAUSES_DROPPED: &[&str] = &[
    "throw X(\"m ${e.cause}\")",
    "throw X(\"m ${b(e)}\")",
    "throw X(\"m ${e.message ?: e}\")",
    "throw X(\"\"\"m ${e.cause}\"\"\")",
    "throw X(\"m \" + e)",
    "throw X(b + \"m \" + e)",
    "throw X(\"m \" + b + e + c)",
    "throw X(e.code(), e.message())",
    "throw X(e.getMessage(), e.getLocalizedMessage())",
    "throw X(e.stackTraceToString())",
    "throw X((e as Y).message)",
    "throw X((e).message)",
    "throw X(b.e)",
    "throw X(b?.e)",
    "throw X(b.e())",
    "throw X(if (e is A) 1 else 2)",
    "throw X(if (b(e)) 1 else 2)",
    "throw X(when (e) { is A -> 1; else -> 2 })",
    "throw X(when { b(e) -> 1; else -> 2 })",
    "throw X(e == b, e is A)",
    "throw X(e > b)",
];

const CAUSES_KEPT: &[&str] = &[
    "throw e",
    "throw X(\"m\", e)",
    "throw X(e)",
    "throw X(message = \"m\", cause = e)",
    "throw X(\"m\").initCause(e)",
    "throw X(\"m\").apply { initCause(e) }",
    "throw X(wrap(e))",
    "throw X(e.cause)",
    "throw X(e as Y)",
    "throw X(e.unwrap())",
    "throw X((e as Y).unwrap())",
    "throw X((e as Y).cause)",
    "throw X(b + e)",
    "throw X(if (b) e else c)",
    "throw X(when (b) { is A -> e; else -> c })",
    "throw X(when (val g = e) { is A -> g; else -> c })",
    "throw X(e ?: b)",
    "throw X(\"m\" to e)",
    "throw X(e).b()",
    "throw e.toDomain()",
    "throw e.cause!!",
    "val g = fun() { throw X() }",
    "fun g() { throw X() }",
    "val g = object : G { override fun h() { throw X() } }",
    "return",
    // The value reaches the exception under another name.
    "val g = e; throw X(g)",
    "val g = e.cause ?: e; throw X(\"m\", g)",
    "val g: T = wrap(e); val h = g; throw X(h)",
    "val g by lazy { e }; throw X(g)",
    "var g: T? = null; g = e; throw X(g)",
    "val g = e; b { throw X(g) }",
    "when (val g = e) { is A -> throw X(g) }",
    "b.addSuppressed(e); throw X(b)",
    "b.initCause(e); throw b.toDomain()",
    "val g = T().also { it.initCause(e) }; throw X(g)",
    "val g = b.initCause(e); throw X(g)",
    "val g = run { return@run e }; throw X(g)",
    "val (g, h) = wrap(e); throw X(g)",
    "val (g, h) = wrap(e); throw X(h)",
    "val g = try { b() } catch (h: H) { e }; throw X(g)",
    "throw X(try { b() } catch (h: H) { e })",
    "throw b.also { c() }",
    "throw X(run { return@run e })",
    "val g = run l@{ return@l e }; throw X(g)",
    "val g = b(l@ { return@l e }); throw X(g)",
    "val g = run { b { return@run e } }; throw X(g)",
    "val g = run { val h = b ?: return@run e; c }; throw X(g)",
    "var g: T? = null; try { b() } catch (h: H) { g = e }; throw X(g)",
    "val g = T(); try { b() } catch (h: H) { g.addSuppressed(e) }; throw X(g)",
    "val g = try { b() } catch (h: H) { val k = e; k }; throw X(g)",
    "try { b() } catch (g: G) { e.addSuppressed(g); throw X(e) }",
];

/// Clauses that give a name to something else, and drop the caught exception.
const OTHERS_NAMED: &[&str] = &[
    "val g = b; throw X(g)",
    "val g = e.message; throw X(g)",
    "val g = \"m $e\"; throw X(g)",
    "val g = if (e is A) 1 else 2; throw X(g)",
    "val g = b ?: return e; throw X(g)",
    "val g = b ?: throw e; throw X(g)",
    "val (g, h) = b; throw X(g)",
    "val (e, g) = b; throw X(g)",
    "val g = f(e = b); throw X(g)",
    "val g = fun() { e }; throw X(g)",
    "var g: T? = e.message; g = b; throw X(g)",
    "when (val g = b) { is A -> throw X(g) }",
    "b.addSuppressed(c); throw X(b)",
    "b.add(e); throw X(b)",
    "b.addSuppressed(e); throw X()",
    "val g = e; try { b() } catch (h: H) { throw X(g) }",
    "throw X(try { b() } catch (h: H) { h })",
    "val g = try { b() } catch (h: H) { h }; throw X(g)",
    // The clause nested inside gives the name to its own exception.
    "throw X(try { b() } catch (e: H) { c })",
    "throw X(try { b() } catch (e: H) { e })",
    "val g = try { b() } catch (e: H) { null }; throw X(g)",
    "val g = try { b() } catch (e: H) { wrap(e) }; throw X(g)",
    // The value leaves the code around the name.
    "throw X(b ?: return e)",
    "val g = b ?: return@launch wrap(e); throw X(g)",
    "run { val g = b ?: return@run e; throw X(g) }",
    "run { val g = b { return@run e }; throw X(g) }",
    "val g = run { val h = run l@{ return@l e }; c }; throw X(g)",
    "b.addSuppressed(c ?: return e); throw X(b)",
    // Only text about the value is attached.
    "b.addSuppressed(c(e.message)); throw X(b)",
];

/// The exception a `throw` is told by: the last call that makes another value.
const THROWN: &[(&str, &str)] = &[
    ("X(\"m\")", "X"),
    ("a.X()", "X"),
    ("X().apply { b() }", "X"),
    ("X().also { b() }.initCause(b)", "X"),
    ("X.A.b(\"m\").toException()", "toException"),
    ("X().c().apply { b() }", "c"),
    ("(X()).apply { b() }", "X"),
];

/// What the cause check names in a clause that holds `body`.
fn named(body: &str) -> Box<[String]> {
    let source = format!("fun f() {{ try {{ a() }} catch (e: E) {{ {body} }} }}\n");
    raised("dropped-exception-cause", "A.kt", &source)
        .into_iter()
        .map(|(_, _, name)| name)
        .collect()
}

pub(crate) fn a_caught_exception_is_followed_to_the_one_thrown() {
    for kept in CAUSES_KEPT {
        assert!(named(kept).is_empty(), "{kept}");
    }
    for dropped in CAUSES_DROPPED.iter().chain(OTHERS_NAMED) {
        assert_eq!(*named(dropped), ["X"], "{dropped}");
    }
    for (thrown, name) in THROWN {
        assert_eq!(*named(&format!("throw {thrown}")), [*name], "{thrown}");
    }
    let outside = "fun f() { throw X() }\n";
    assert_eq!(raised("dropped-exception-cause", "A.kt", outside), []);
}
