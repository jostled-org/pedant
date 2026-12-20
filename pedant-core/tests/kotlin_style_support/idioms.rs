//! Each Kotlin check fires on its pattern and stays quiet on the near misses
//! beside it.
//!
//! A row switches on the one check it is about, the way `.pedant.toml` spells
//! it, so it proves that check and nothing a neighbour happens to report.

use pedant_core::check_config::{CheckConfig, ConfigFile};
use pedant_core::lint::analyze_kotlin;

/// The line, the column, and the spelling that opens the message.
pub(crate) type Site = (usize, usize, &'static str);

/// What the check `code` alone reports on `source` at `path`.
pub(crate) fn raised(code: &str, path: &str, source: &str) -> Vec<(usize, usize, String)> {
    let switch = format!("check_{} = true\n", code.replace('-', "_"));
    let file: ConfigFile = toml::from_str(&switch).unwrap_or_else(|error| panic!("{error}"));
    let found = analyze_kotlin(path, source, &CheckConfig::from_config_file(&file))
        .unwrap_or_else(|error| panic!("{error}: {source}"));
    found
        .iter()
        .map(|violation| {
            assert_eq!(violation.violation_type.code(), code, "{source}");
            let spelling = violation.message.split('`').nth(1).unwrap_or_default();
            assert!(
                violation.message.starts_with('`') && !spelling.is_empty(),
                "the message opens with a spelling: {}",
                violation.message
            );
            (violation.line, violation.column, spelling.to_owned())
        })
        .collect()
}

/// A check's code, a source at `src/main/kotlin/A.kt`, and what it raises.
type Row = (&'static str, &'static str, &'static [Site]);

fn assert_rows(rows: &[Row]) {
    for &(code, source, expected) in rows {
        let found = raised(code, "src/main/kotlin/A.kt", source);
        let found: Vec<_> = found
            .iter()
            .map(|(line, column, spelling)| (*line, *column, spelling.as_str()))
            .collect();
        assert_eq!(found, expected, "{code}: {source}");
    }
}

const ERRORS: &[Row] = &[
    (
        "not-null-assertion",
        "fun f(a: A?) = a!!.b\nfun g(a: A?) =\n  a.c()!!\n",
        &[(1, 16, "!!"), (3, 3, "!!")],
    ),
    (
        "not-null-assertion",
        "fun f(a: Boolean) = !(!a) ?: b?.c\n",
        &[],
    ),
    (
        "not-null-assertion",
        "fun f() {\n  a!!.b = 3\n  a!![0] = 1\n  a!!.b!!.c += 2\n  a!![b!!] = c\n  (a!!).b = 1\n  a!!++\n}\n",
        &[
            (2, 3, "!!"),
            (3, 3, "!!"),
            (4, 3, "!!"),
            (4, 3, "!!"),
            (5, 3, "!!"),
            (5, 7, "!!"),
            (6, 4, "!!"),
            (7, 3, "!!"),
        ],
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { throw X() } }\n",
        &[(1, 38, "X")],
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { b { throw y.X(\"m $e ${e.message}\", e.code) } } }\n",
        &[(1, 42, "X")],
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (_: E) { throw (X()) } }\n",
        &[(1, 38, "X")],
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { try { b() } catch (g: G) { throw X(e) } } }\n",
        &[(1, 65, "X")],
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { throw X(e.toString()) } }\n",
        &[(1, 38, "X")],
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { throw X(\"m ${e}\", e = 1) } }\n",
        &[(1, 38, "X")],
    ),
];

const COROUTINES: &[Row] = &[
    (
        "unstructured-coroutine",
        "fun f() { GlobalScope.launch { a() } }\n",
        &[(1, 11, "GlobalScope")],
    ),
    (
        "unstructured-coroutine",
        "fun f() = kotlinx.coroutines.GlobalScope.async { a() }\n",
        &[(1, 11, "GlobalScope")],
    ),
    (
        "unstructured-coroutine",
        "fun f() {\n  CoroutineScope(x).launch { a() }\n  MainScope().launch { a() }\n}\n",
        &[(2, 3, "CoroutineScope"), (3, 3, "MainScope")],
    ),
    (
        "unstructured-coroutine",
        "class A { private val s = CoroutineScope(x); fun f() = s.launch { a() } }\n",
        &[],
    ),
    (
        "unstructured-coroutine",
        "val c = CoroutineScope(x).coroutineContext\nval d = f(MainScope())\n",
        &[],
    ),
    (
        "unstructured-coroutine",
        "val s = CoroutineScope(x).apply { a() }\nval t = MainScope().also { a() }\n",
        &[],
    ),
    (
        "unstructured-coroutine",
        "fun f() = CoroutineScope(x).run { launch { a() } }\n",
        &[(1, 11, "CoroutineScope")],
    ),
    (
        "run-blocking",
        "fun f() = runBlocking { a() }\nclass A { fun main() { runBlocking { a() } } }\n",
        &[(1, 11, "runBlocking"), (2, 24, "runBlocking")],
    ),
    (
        "run-blocking",
        "fun main() {\n  fun g() { runBlocking { a() } }\n}\n",
        &[(2, 13, "runBlocking")],
    ),
    (
        "run-blocking",
        "fun main() = runBlocking { b { runBlocking { a() } } }\n",
        &[],
    ),
    (
        "hardcoded-dispatcher",
        "fun f() {\n  withContext(Dispatchers.IO) { a() }\n  val d = kotlinx.coroutines.Dispatchers.Main.immediate\n}\n",
        &[(2, 15, "Dispatchers.IO"), (3, 11, "Dispatchers.Main")],
    ),
    (
        "hardcoded-dispatcher",
        "class A {\n  val d = Dispatchers.Default\n  @Named(\"u\") fun u() = Dispatchers.Unconfined\n}\n",
        &[
            (2, 11, "Dispatchers.Default"),
            (3, 25, "Dispatchers.Unconfined"),
        ],
    ),
    (
        "hardcoded-dispatcher",
        "class A(val d: D = Dispatchers.IO) {\n  constructor(d: D = Dispatchers.IO) : this(d)\n  fun f(d: D = Dispatchers.IO) = d\n}\n",
        &[],
    ),
    (
        "hardcoded-dispatcher",
        "@Provides @Named(\"io\") fun f(): D = Dispatchers.IO\n@dagger.Provides fun g(): D { return Dispatchers.IO }\n",
        &[],
    ),
    (
        "hardcoded-dispatcher",
        "fun f() = Dispatchers.other\nfun g() = MyDispatchers.IO\n",
        &[],
    ),
];

const DECLARATIONS: &[Row] = &[
    (
        "exposed-mutable-state",
        "class A(val a: MutableList<Int>) {\n  val b: java.util.ArrayList<Int>? = c()\n  protected val d = MutableStateFlow(0)\n  internal var e = kotlin.collections.mutableListOf<Int>()\n}\nval f: HashMap<Int, Int> = g()\n",
        &[
            (1, 9, "a"),
            (2, 3, "b"),
            (3, 3, "d"),
            (4, 3, "e"),
            (6, 1, "f"),
        ],
    ),
    (
        "exposed-mutable-state",
        "class A(private val a: MutableList<Int>, b: MutableList<Int>) {\n  private val c = mutableListOf<Int>()\n  override val d = mutableListOf<Int>()\n  val e: List<Int> = mutableListOf()\n  val g = c.toList()\n  var h by mutableStateOf(0)\n  fun i() { val j = mutableListOf<Int>() }\n  init { val k = mutableListOf<Int>() }\n}\n",
        &[],
    ),
    (
        "exposed-mutable-state",
        "private class A { val b = mutableListOf<Int>(); class C { val d = mutableListOf<Int>() } }\nval e = object : F { val g = mutableListOf<Int>() }\nprivate val h = mutableListOf<Int>()\n",
        &[],
    ),
    (
        "mutable-data-class",
        "data class A(var a: Int, val b: Int, private var c: Int)\n",
        &[(1, 14, "a"), (1, 38, "c")],
    ),
    (
        "mutable-data-class",
        "data class A(val a: Int, val e: E = object : E { class F(var g: Int) }) { var b = 1 }\nclass C(var d: Int)\n",
        &[],
    ),
    (
        "lateinit-usage",
        "class A {\n  lateinit var b: B\n  private lateinit var c: C\n}\n",
        &[(2, 3, "b"), (3, 3, "c")],
    ),
    (
        "lateinit-usage",
        "class A {\n  @Inject lateinit var b: B\n  @BindView(1) internal lateinit var c: C\n  var d: D? = null\n}\n",
        &[],
    ),
    (
        "lateinit-usage",
        "fun f() {\n  lateinit var a: A\n  if (b) { lateinit var c: C }\n}\nclass D { init { lateinit var e: E } }\n",
        &[],
    ),
    ("lateinit-usage", "lateinit var a: A\n", &[(1, 1, "a")]),
    (
        "tuple-return",
        "fun a(): Pair<Int, Int> = b()\nclass C(val d: Triple<A, B, C>?) {\n  val e: kotlin.Pair<Int, Int> get() = b()\n  protected fun f(): Pair<A, B> { return b() }\n}\n",
        &[(1, 1, "a"), (2, 9, "d"), (3, 3, "e"), (4, 3, "f")],
    ),
    (
        "tuple-return",
        "private fun a(): Pair<Int, Int> = b()\nclass C {\n  override fun d(): Pair<A, B> = b()\n  fun e(): List<Pair<A, B>> = b()\n  fun f(p: Pair<A, B>) { fun g(): Pair<A, B> = b(); val h: Pair<A, B> = b() }\n  fun i(): other.Pair<A, B> = b()\n  fun Pair<A, B>.j(): A = b()\n}\n",
        &[],
    ),
];

const SHAPES: &[Row] = &[
    (
        "nested-scope-function",
        "fun f() {\n  a?.let { b.map { it.also { c() }.run { with(it) { d() } } } }\n}\n",
        &[(2, 3, "let")],
    ),
    (
        "nested-scope-function",
        "fun f() { a.apply({ b.let { c() } }) }\nfun g() { a.run { b.also { c() } }; a.let { b.run { c() } } }\n",
        &[(1, 11, "apply"), (2, 11, "run"), (2, 37, "let")],
    ),
    (
        "nested-scope-function",
        "fun f() { a.let { b() }.also { c() }.run { d() } }\n",
        &[],
    ),
    (
        "nested-scope-function",
        "fun f() {\n  a.let { fun g() { b.let { c() } } }\n  a.let { object : H { override fun i() { b.let { c() } } } }\n  a.let { b.run() }\n  a.let { b.let(::c) }\n  with(a.let { b }) { c() }\n}\n",
        &[],
    ),
    (
        "extension-dump-file",
        "@file:JvmName(\"A\")\n\npackage p\n\nimport q.R\n\n/** why */\nfun String.a() = 1\nval String?.b: Int\n  get() = 2\n",
        &[(1, 1, "String")],
    ),
    (
        "extension-dump-file",
        "fun List<Int>.a() = 1\ninternal fun <T> List<T>.b() = 2\n",
        &[(1, 1, "List")],
    ),
    ("extension-dump-file", "fun String.a() = 1\n", &[]),
    (
        "extension-dump-file",
        "fun (String).a() = 1\nvar String.b: Int\n  get() = 2\n  set(c) {}\n",
        &[(1, 1, "String")],
    ),
    (
        "extension-dump-file",
        "#!/usr/bin/env kotlin\nfun String.a() = 1\nfun String.b() = 2\n",
        &[(1, 1, "String")],
    ),
    (
        "extension-dump-file",
        "fun String.a() = 1\nfun Int.b() = 2\n",
        &[],
    ),
    (
        "extension-dump-file",
        "fun String.a() = 1\nfun String.b() = 2\nfun c() = 3\n",
        &[],
    ),
    (
        "extension-dump-file",
        "fun String.a() = 1\nfun String.b() = 2\nclass C\n",
        &[],
    ),
    (
        "extension-dump-file",
        "fun <T> T.a() = 1\nfun <T : Any> T.b() = 2\n",
        &[],
    ),
    (
        "extension-dump-file",
        "fun x.A.a() = 1\nfun y.A.b() = 2\n",
        &[],
    ),
    (
        "extension-dump-file",
        "class C { fun String.a() = 1; fun String.b() = 2 }\n",
        &[],
    ),
];

pub(crate) fn kotlin_error_checks_fire_on_their_pattern() {
    assert_rows(ERRORS);
}

pub(crate) fn kotlin_coroutine_checks_fire_on_their_pattern() {
    assert_rows(COROUTINES);
}

pub(crate) fn kotlin_declaration_checks_fire_on_their_pattern() {
    assert_rows(DECLARATIONS);
}

pub(crate) fn kotlin_shape_checks_fire_on_their_pattern() {
    assert_rows(SHAPES);
}

/// Whether a path is in a source set that Gradle or a plugin of its names for
/// tests.
const TEST_SOURCES: &[(&str, bool)] = &[
    ("app/src/test/kotlin/A.kt", true),
    ("src/testFixtures/kotlin/A.kt", true),
    ("src/testDemo/kotlin/A.kt", true),
    ("src/androidTest/kotlin/A.kt", true),
    ("src/androidTestDemo/kotlin/A.kt", true),
    ("src/commonTest/kotlin/A.kt", true),
    ("./src/jvmTest/A.kt", true),
    (r"app\src\test\kotlin\A.kt", true),
    // The last part is the file, whatever it is called.
    ("src/testHelpers.kt", false),
    ("src/androidTestUtil.kt", false),
    ("app/src/test", false),
    // A package named `src` can hold a source set further down.
    ("src/main/src/test/A.kt", true),
    ("src/test/kotlin/src/main/A.kt", false),
    // Only the last source set counts, so a checkout below one is no test.
    ("/src/testApp/app/src/main/kotlin/A.kt", false),
    ("src/main/kotlin/test/A.kt", false),
    ("src/testing/kotlin/A.kt", false),
    ("src/contest/kotlin/A.kt", false),
    ("src/Test.kt", false),
    ("test/kotlin/A.kt", false),
    ("mysrc/test/A.kt", false),
    ("A.kt", false),
];

pub(crate) fn gradle_test_source_sets_follow_the_rule() {
    let blocking = "fun f() = runBlocking { a() }\n";
    let late = "class A { lateinit var b: B }\n";
    for &(path, is_test) in TEST_SOURCES {
        assert_eq!(
            raised("run-blocking", path, blocking).is_empty(),
            is_test,
            "{path}"
        );
        assert_eq!(
            raised("lateinit-usage", path, late).is_empty(),
            is_test,
            "{path}"
        );
    }
    let asserted = raised(
        "not-null-assertion",
        "src/test/kotlin/A.kt",
        "val a = b!!\n",
    );
    assert_eq!(
        asserted.len(),
        1,
        "a check that does not exempt tests still runs"
    );
}
