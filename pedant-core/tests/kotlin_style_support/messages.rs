//! The exact message of each Kotlin check.

use pedant_core::check_config::{CheckConfig, ConfigFile};
use pedant_core::lint::analyze_kotlin;

/// The check, a source with one finding of it, and what it says.
const MESSAGES: &[(&str, &str, &str)] = &[
    (
        "not-null-assertion",
        "val a = b!!\n",
        "`!!` throws when the value is null, handle the null with `?:` or `?.let`, or name the assumption with `requireNotNull`",
    ),
    (
        "swallowed-exception",
        "fun f() { try { a() } catch (e: E) {} }\n",
        "`E` is caught and dropped, handle it, narrow it and rethrow the rest, or let it propagate",
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { throw X() } }\n",
        "`X` is thrown without the caught exception, pass it as the cause or rethrow the original",
    ),
    (
        "generic-catch",
        "fun f() { try { a() } catch (e: Exception) { b() } }\n",
        "`Exception` covers programming errors too, catch the type the call throws or let it propagate",
    ),
    (
        "swallowed-cancellation",
        "suspend fun f() { try { a() } catch (e: Exception) { b() } }\n",
        "`Exception` caught in suspend code swallows cancellation, rethrow `CancellationException`, call `ensureActive()`, or catch a narrower type",
    ),
    (
        "swallowed-cancellation",
        "suspend fun f() { runCatching { a() } }\n",
        "`runCatching` in suspend code catches cancellation too, use a `try` that rethrows `CancellationException` or catches a narrower type",
    ),
    (
        "unstructured-coroutine",
        "fun f() { GlobalScope.launch { a() } }\n",
        "`GlobalScope` starts work outside the scope of this code, use `coroutineScope { }` in a suspend function or the scope of the object that owns the work",
    ),
    (
        "run-blocking",
        "fun f() = runBlocking { a() }\n",
        "`runBlocking` holds its thread until the coroutine ends, make the caller `suspend` or launch in the owning scope",
    ),
    (
        "hardcoded-dispatcher",
        "val a = Dispatchers.IO\n",
        "`Dispatchers.IO` is fixed where it is used, inject the dispatcher or make it a default parameter",
    ),
    (
        "exposed-mutable-state",
        "val a = mutableListOf<A>()\n",
        "`a` lets any caller change it, keep it private behind a read-only view or return a read-only copy",
    ),
    (
        "mutable-data-class",
        "data class A(var b: B)\n",
        "`b` is a `var` that `equals` and `hashCode` read, use `val` and `copy()` or a plain class",
    ),
    (
        "lateinit-usage",
        "class A { lateinit var b: B }\n",
        "`b` is `lateinit`, so an early read throws: take it in the constructor, use `by lazy`, or make it nullable",
    ),
    (
        "nested-scope-function",
        "fun f() { a.let { b.run { c() } } }\n",
        "`let` holds another scope function in its lambda, name the intermediate value or extract a function",
    ),
    (
        "tuple-return",
        "fun a(): Pair<A, B> = b()\n",
        "`a` is declared as a tuple, whose parts have no names: return a named data class or split it",
    ),
    (
        "extension-dump-file",
        "fun A.b() = 1\nfun A.c() = 2\n",
        "`A` extensions are all this file holds, move each beside its client or into the type",
    ),
];

pub(crate) fn each_kotlin_message_is_exact() {
    for (code, source, expected) in MESSAGES {
        let switch = format!("check_{} = true\n", code.replace('-', "_"));
        let file: ConfigFile = toml::from_str(&switch).unwrap_or_else(|error| panic!("{error}"));
        let found = analyze_kotlin("A.kt", source, &CheckConfig::from_config_file(&file))
            .unwrap_or_else(|error| panic!("{error}: {source}"));
        let found: Vec<&str> = found.iter().map(|violation| &*violation.message).collect();
        assert_eq!(found, [*expected], "{code}");
    }
}
