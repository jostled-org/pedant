//! What a `catch` clause is told, and where code can be cancelled.

use pedant_core::check_config::{CheckConfig, ConfigFile};
use pedant_core::lint::analyze_kotlin;

use crate::kotlin_idioms::raised;

/// The checks that judge a clause, and the one that judges a throw inside it.
const CLAUSE_CHECKS: &str = "check_swallowed_cancellation = true\n\
    check_swallowed_exception = true\ncheck_generic_catch = true\n\
    check_dropped_exception_cause = true\n";

/// The codes the clause checks raise on `source`, in source order, with the
/// switches in `toml`.
fn codes(source: &str, toml: &str) -> Vec<&'static str> {
    let file: ConfigFile = toml::from_str(toml).unwrap_or_else(|error| panic!("{error}"));
    analyze_kotlin("A.kt", source, &CheckConfig::from_config_file(&file))
        .unwrap_or_else(|error| panic!("{error}: {source}"))
        .iter()
        .map(|violation| violation.violation_type.code())
        .collect()
}

/// The clauses of one `try`, then what they raise outside suspend context and
/// inside it.
type Clauses = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

const CANCELLED: &[&str] = &["swallowed-cancellation"];
const SWALLOWED: &[&str] = &["swallowed-exception"];
const GENERIC: &[&str] = &["generic-catch"];
const NONE: &[&str] = &[];

const CLAUSES: &[Clauses] = &[
    ("catch (e: Exception) {}", SWALLOWED, CANCELLED),
    ("catch (e: Exception) { /* why */ }", SWALLOWED, CANCELLED),
    ("catch (e: Exception) { b() }", GENERIC, CANCELLED),
    ("catch (e: kotlin.Throwable) { b() }", GENERIC, CANCELLED),
    (
        "catch (e: java.lang.RuntimeException) { b() }",
        GENERIC,
        CANCELLED,
    ),
    ("catch (e: x.Exception) { b() }", NONE, NONE),
    ("catch (e: IllegalStateException) { b() }", NONE, CANCELLED),
    ("catch (e: IOException) { b() }", NONE, NONE),
    ("catch (e: IOException) {}", SWALLOWED, SWALLOWED),
    ("catch (e: Exception) { throw e }", NONE, NONE),
    (
        "catch (e: Exception) { if (b) throw e else c() }",
        NONE,
        NONE,
    ),
    (
        "catch (e: Exception) { try { throw e } catch (g: G) { c() } }",
        NONE,
        NONE,
    ),
    (
        "catch (e: Exception) { try { b() } catch (g: G) { throw e } }",
        NONE,
        NONE,
    ),
    (
        "catch (e: Exception) { try { b() } catch (g: G) { ensureActive() } }",
        GENERIC,
        NONE,
    ),
    (
        "catch (e: Exception) { fun g() { throw e } }",
        GENERIC,
        CANCELLED,
    ),
    ("catch (e: Exception) { b { throw e } }", NONE, NONE),
    (
        "catch (e: Exception) { ensureActive(); b() }",
        GENERIC,
        NONE,
    ),
    (
        "catch (e: Exception) { currentCoroutineContext().ensureActive() }",
        GENERIC,
        NONE,
    ),
    (
        "catch (e: CancellationException) { throw e } catch (e: Exception) { b() }",
        GENERIC,
        NONE,
    ),
    (
        "catch (e: CancellationException) { throw e } catch (e: Exception) {}",
        SWALLOWED,
        SWALLOWED,
    ),
    (
        "catch (e: Exception) { b() } catch (e: CancellationException) { throw e }",
        GENERIC,
        CANCELLED,
    ),
    (
        "catch (e: IOException) { throw e } catch (e: Exception) { b() }",
        GENERIC,
        CANCELLED,
    ),
    ("catch (e: CancellationException) { b() }", NONE, CANCELLED),
    (
        "catch (e: kotlinx.coroutines.CancellationException) {}",
        SWALLOWED,
        CANCELLED,
    ),
    (
        "catch (e: CancellationException) { ensureActive() }",
        NONE,
        NONE,
    ),
    (
        "catch (e: CancellationException) { currentCoroutineContext().ensureActive(); b() }",
        NONE,
        NONE,
    ),
    (
        "catch (e: java.util.concurrent.CancellationException) { b() }",
        NONE,
        CANCELLED,
    ),
    (
        "catch (e: java.lang.IllegalStateException) { b() }",
        NONE,
        CANCELLED,
    ),
    ("catch (e: Error) { b() }", NONE, NONE),
    (
        "catch (e: TimeoutCancellationException) { b() }",
        NONE,
        NONE,
    ),
    (
        "catch (e: Exception) { throw X() }",
        &["dropped-exception-cause"],
        &["dropped-exception-cause"],
    ),
    (
        "catch (e: Exception) { b() } finally { try { c() } catch (g: Exception) {} }",
        &["generic-catch", "swallowed-exception"],
        &["swallowed-cancellation", "swallowed-cancellation"],
    ),
];

pub(crate) fn one_verdict_per_catch_clause() {
    for (clauses, blocking, suspending) in CLAUSES {
        for (keyword, expected) in [("", blocking), ("suspend ", suspending)] {
            let source = format!("{keyword}fun f() {{ try {{ a() }} {clauses} }}\n");
            assert_eq!(codes(&source, CLAUSE_CHECKS), *expected, "{source}");
        }
    }
}

/// A clause is judged by the first check that is on and has something to say
/// about it, so switching one off leaves the next to speak.
pub(crate) fn a_clause_falls_to_the_next_check_that_is_on() {
    let source = "suspend fun f() { try { a() } catch (e: Exception) {} }\n";
    assert_eq!(
        codes(source, "check_swallowed_exception = true\n"),
        SWALLOWED
    );
    assert_eq!(codes(source, "check_generic_catch = true\n"), NONE);
    let blocking = source.replace("suspend ", "");
    assert_eq!(codes(&blocking, "check_generic_catch = true\n"), NONE);
}

/// The clause, its site, and the type it names.
pub(crate) fn clause_verdicts_stand_at_the_clause_and_name_its_type() {
    let source = "suspend fun f() {\n  try { a() }\n  catch (e: kotlin.Exception) { b() }\n}\n";
    let expected = [(3, 3, String::from("kotlin.Exception"))];
    assert_eq!(raised("swallowed-cancellation", "A.kt", source), expected);
}

/// Sources that hold one `runCatching` in suspend context.
const SUSPENDING: &[&str] = &[
    "suspend fun f() { runCatching { a() } }",
    "suspend fun f() = x.runCatching { a() }",
    "suspend fun f() { b { runCatching { a() } } }",
    "suspend fun f() { if (b) c(runCatching { a() }) }",
    "fun f() { s.launch { runCatching { a() } } }",
    "fun f() { s.launch(x, block = { runCatching { a() } }) }",
    "fun f() { s.launch l@{ runCatching { a() } } }",
    "fun f() { s.launch(l@{ runCatching { a() } }) }",
    "fun f() { s.async(x) { runCatching { a() } } }",
    "fun main() = runBlocking { runCatching { a() } }",
    "fun f() { withContext(x) { runCatching { a() } } }",
    "fun f() { coroutineScope { runCatching { a() } } }",
    "fun f() { supervisorScope { runCatching { a() } } }",
    "fun f() { withTimeout(1) { runCatching { a() } } }",
    "fun f() { withTimeoutOrNull(1) { runCatching { a() } } }",
    "fun f() = flow<Int> { runCatching { a() } }",
    "fun f() = channelFlow { runCatching { a() } }",
    "fun f() = callbackFlow { runCatching { a() } }",
    "fun f() = s.produce { runCatching { a() } }",
    "fun f() = runTest { runCatching { a() } }",
    "fun f() { o.repeatOnLifecycle(x) { runCatching { a() } } }",
    "val f = suspend { runCatching { a() } }",
    "val f = suspend fun() { runCatching { a() } }",
    "suspend fun f() { val g = object : G(runCatching { a() }) {} }",
    "val f = object : G { override suspend fun h() { runCatching { a() } } }",
];

/// Sources whose `runCatching` runs outside suspend context.
const BLOCKING: &[&str] = &[
    "fun f() { runCatching { a() } }",
    "fun f() { b { runCatching { a() } } }",
    "suspend fun f() { fun g() { runCatching { a() } } }",
    "suspend fun f() { val g = fun() { runCatching { a() } } }",
    "suspend fun f() { val g = object : G { override fun h() { runCatching { a() } } } }",
    "suspend fun f() { val g = object : G { val h = runCatching { a() } } }",
    "suspend fun f(x: X = runCatching { a() }) {}",
    "suspend fun f() { class A(val b: Int = runCatching { 1 }.getOrThrow()) }",
    "suspend fun f() { class A : B(runCatching { a() }) }",
    "class A { val b get() = runCatching { a() } }",
    "val a = runCatching { a() }",
    "fun f() { s.launch(runCatching { a() }) { } }",
    "fun f() { launch(b({ runCatching { a() } })) { } }",
    "suspend fun f() { g::runCatching }",
];

pub(crate) fn suspend_context_follows_the_rule() {
    for (sources, count) in [(SUSPENDING, 1), (BLOCKING, 0)] {
        for source in sources {
            let found = raised("swallowed-cancellation", "A.kt", source);
            assert_eq!(found.len(), count, "{source}");
            assert!(found.iter().all(|(_, _, named)| named == "runCatching"));
        }
    }
}
