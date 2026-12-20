//! The spec's execution-context table: every finding of one Kotlin file
//! carries the context its path and its declarations choose, whichever tier
//! read it.

use std::time::{Duration, Instant};

use pedant_types::{Capability, ExecutionContext, SymbolAttributionStatus};

use super::kotlin_cases::{BROKEN_TAIL, BUILD_HOOK, assert_one_context, kotlin};

/// One row of the execution-context table: a path, the class header its
/// source declares, and the context every finding must carry.
type ContextRow = (&'static str, &'static str, Option<ExecutionContext>);

/// A path that chooses no context of its own, so only the header can.
const CONVENTIONS: &str = "build-logic/convention/src/main/kotlin/Conventions.kt";

/// One row per line of the spec's table, one per plugin target, and the near
/// misses each rule must refuse.
const CONTEXT_ROWS: [ContextRow; 56] = [
    ("build.gradle.kts", "class Conventions", BUILD_HOOK),
    ("app/settings.gradle.kts", "class Conventions", BUILD_HOOK),
    (
        "buildSrc/src/main/kotlin/Conventions.kt",
        "class Conventions",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions : Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "abstract class Conventions : Plugin<Settings>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions : org.gradle.api.Plugin<Gradle>",
        BUILD_HOOK,
    ),
    ("src/main/kotlin/App.kt", "class Conventions", None),
    // A plugin of anything else is not a Gradle plugin.
    (CONVENTIONS, "class Conventions : Plugin<Foo>", None),
    // A directory whose name only begins with `buildSrc` is not one.
    ("tools/buildSrcLegacy/App.kt", "class Conventions", None),
    // A name that only contains `.gradle` is not a Gradle script.
    (
        "src/main/kotlin/my.gradle.helpers.kt",
        "class Conventions",
        None,
    ),
    // A supertype list may continue on the next line.
    (
        CONVENTIONS,
        "class Conventions :\n    Plugin<Project>",
        BUILD_HOOK,
    ),
    // A constructor's parameters may span lines before the supertypes.
    (
        CONVENTIONS,
        "class Conventions(\n    val name: String,\n) : Plugin<Project>",
        BUILD_HOOK,
    ),
    // Gradle applies a class; an interface is never instantiated.
    (CONVENTIONS, "interface Conventions : Plugin<Project>", None),
    // A header in a documentation comment declares nothing.
    (
        CONVENTIONS,
        "/**\n * class Old : Plugin<Project>\n */\nclass Conventions",
        None,
    ),
    // A companion object is an object.
    (
        CONVENTIONS,
        "class Holder { companion object : Plugin<Project> {} }\nclass Conventions",
        BUILD_HOOK,
    ),
    // A type parameter's bound is not a supertype.
    (
        CONVENTIONS,
        "class Conventions<T : Any> : Plugin<Project>",
        BUILD_HOOK,
    ),
    (CONVENTIONS, "class Conventions<T : Plugin<Project>>", None),
    // A keyword inside a longer name opens nothing.
    (
        CONVENTIONS,
        "val objectFactory: Plugin<Project>? = null\nclass Conventions",
        None,
    ),
    // A type argument of another supertype is not a supertype.
    (
        CONVENTIONS,
        "class Conventions : Wrapper<Plugin<Project>>",
        None,
    ),
    // A constructor parameter's type is not a supertype.
    (
        CONVENTIONS,
        "class Conventions(val plugin: Plugin<Project>)",
        None,
    ),
    // Gradle applies a plugin by its class, so an anonymous object never runs
    // as one.
    (
        CONVENTIONS,
        "val anonymous = object : Plugin<Project> {}\nclass Conventions",
        None,
    ),
    // A block comment hides a header on any of its lines.
    (
        CONVENTIONS,
        "/*\nclass Old : Plugin<Project>\n*/\nclass Conventions",
        None,
    ),
    (
        CONVENTIONS,
        "val x = 1 /* class Old : Plugin<Project> */\nclass Conventions",
        None,
    ),
    // A `;` ends a bodiless header; what follows is another statement.
    (
        CONVENTIONS,
        "class Marker; val plugin: Plugin<Project>? = null\nclass Conventions",
        None,
    ),
    // A string is text, not a declaration.
    (
        CONVENTIONS,
        "val s = \"class Old : Plugin<Project>\"\nclass Conventions",
        None,
    ),
    // A header in a comment declares nothing.
    (
        CONVENTIONS,
        "// class Old : Plugin<Project>\nclass Conventions",
        None,
    ),
    // The primary constructor may open on its own line, after its annotations and
    // modifiers.
    (
        CONVENTIONS,
        "class Conventions\n@Inject constructor(val name: String) : Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions\ninternal constructor(val name: String) : Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions\nconstructor(\n    val name: String,\n) :\n    Plugin<Project>",
        BUILD_HOOK,
    ),
    // What follows a bodiless class is another declaration, not its header.
    (
        CONVENTIONS,
        "class Marker\nval plugin: Plugin<Project>? = null\nclass Conventions",
        None,
    ),
    (
        CONVENTIONS,
        "class Marker\ninternal val plugin: Plugin<Project>? = null\nclass Conventions",
        None,
    ),
    // A `where` clause follows the supertypes and is none of them.
    (
        CONVENTIONS,
        "class Conventions<T> : Plugin<Project> where T : Comparable<T>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions<T> where T : Plugin<Project>",
        None,
    ),
    // The arrow of a function type closes no type parameter list.
    (
        CONVENTIONS,
        "class Conventions<F : () -> Unit, T : Any> : Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions<F : () -> Unit, T : Plugin<Project>, U>",
        None,
    ),
    // A delegated supertype is a supertype, and so is an annotated one.
    (
        CONVENTIONS,
        "class Conventions(p: Plugin<Project>) : Plugin<Project> by p",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions : @Suppress(\"x\") Plugin<Project>",
        BUILD_HOOK,
    ),
    // The plugin may come after another supertype.
    (
        CONVENTIONS,
        "class Conventions : Base(1, 2),\n    Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions : Base(1, 2)\n    , Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Conventions(b: Base) : Base by b, Plugin<Project>",
        BUILD_HOOK,
    ),
    // The target may be qualified.
    (
        CONVENTIONS,
        "class Conventions : Plugin<org.gradle.api.Project>",
        BUILD_HOOK,
    ),
    // A name may be quoted, or stand on the line after its keyword.
    (
        CONVENTIONS,
        "class `my-plugin` : Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class\nConventions : Plugin<Project>",
        BUILD_HOOK,
    ),
    // A class reference opens no declaration.
    (
        CONVENTIONS,
        "fun f(k: KClass<*> = Foo::class as KClass<*>, p: Plugin<Project>)",
        None,
    ),
    // An annotation may also stand between the visibility and `constructor`.
    (
        CONVENTIONS,
        "class Conventions\nprivate @Inject constructor(val name: String) : Plugin<Project>",
        BUILD_HOOK,
    ),
    // Annotations may share one bracketed list.
    (
        CONVENTIONS,
        "class Conventions : @[Suppress(\"x\")] Plugin<Project>",
        BUILD_HOOK,
    ),
    // A delegate expression may hold commas of its own, and it ends its line.
    (
        CONVENTIONS,
        "class Conventions : Base by make(1, 2), Plugin<Project>",
        BUILD_HOOK,
    ),
    (
        CONVENTIONS,
        "class Marker(b: Base) : Base by b\nval made = make<Base, Plugin<Project>>()\nclass Conventions",
        None,
    ),
    // A supertype written as a constructor call is still that supertype.
    (
        CONVENTIONS,
        "class Conventions : Plugin<Project>()",
        BUILD_HOOK,
    ),
    // A function type may be a supertype, before or after another.
    (
        CONVENTIONS,
        "class Conventions : (Project) -> Unit, Plugin<Project>",
        BUILD_HOOK,
    ),
    // A type argument in a delegate expression is not an entry, and its commas
    // end none.
    (
        CONVENTIONS,
        "class Conventions : Base by make<Base, Plugin<Project>>()",
        None,
    ),
    (
        CONVENTIONS,
        "class Conventions : Base by make<A, B>(), Plugin<Project>",
        BUILD_HOOK,
    ),
    // The target is the whole type argument, not the end of one.
    (
        CONVENTIONS,
        "class Conventions : Plugin<Wrapper<org.gradle.api.Project>>",
        None,
    ),
    // A multiplatform class marks its constructor as well as itself.
    (
        CONVENTIONS,
        "actual class Conventions actual constructor() : Plugin<Project>",
        BUILD_HOOK,
    ),
    // A plugin passed to a supertype's constructor is an argument.
    (
        CONVENTIONS,
        "class Conventions : Base(1, Plugin<Project> { })",
        None,
    ),
    // A bodiless header ends with its line; the interface after it is not it.
    (
        CONVENTIONS,
        "class Marker : Base\ninterface Contract : Other, Plugin<Project>\nclass Conventions",
        None,
    ),
];

/// The source one context row analyzes: an import, a call in a method, and a
/// key literal, so findings of every origin must take the context.
fn context_source(header: &str) -> String {
    format!(
        "import java.net.Socket\n\n{header} {{\n    fun apply() {{\n        System.getenv(\"HOME\")\n    }}\n}}\n\nval pem = \"-----BEGIN PRIVATE KEY-----\"\n"
    )
}

/// 2.T5 (Invariant 6): every finding of one file carries the context the table
/// chooses for it, in the tree tier and, with a syntax error elsewhere in the
/// file, in the text tier.
#[test]
fn execution_context_follows_the_table() {
    let stated_capabilities = [
        Capability::Network,
        Capability::EnvAccess,
        Capability::Crypto,
    ];
    for (path, header, context) in CONTEXT_ROWS {
        let whole = context_source(header);
        let broken = format!("{whole}{BROKEN_TAIL}");
        for (tier, source) in [("tree", whole.as_str()), ("text", broken.as_str())] {
            let analysis = kotlin(source, path);
            let label = format!("{path} ({header}, {tier} tier)");
            let mut capabilities: Vec<Capability> = analysis
                .profile
                .findings
                .iter()
                .map(|finding| finding.capability)
                .collect();
            capabilities.sort();
            capabilities.dedup();
            let mut expected = stated_capabilities.to_vec();
            expected.sort();
            assert_eq!(
                capabilities, expected,
                "{label}: the import, the call, and the key literal each report"
            );
            assert_one_context(&analysis, &label, context);
        }
        assert_eq!(
            kotlin(&broken, path).symbol_attribution,
            SymbolAttributionStatus::Unavailable,
            "{path}: the broken source took the text tier"
        );
    }
}

/// A source may end inside a header. The line scan reads what is there and
/// refuses nothing, whatever character comes last.
#[test]
fn text_tier_reads_an_unfinished_header() {
    for header in [
        "class Conventions<é",
        "class Conventions(é",
        "class Conventions : Plugin<é",
        "class Conventions : Base by é",
        "class Conventions : @é",
        "class",
    ] {
        let source = format!("import java.net.Socket\n{BROKEN_TAIL}{header}");
        assert_one_context(&kotlin(&source, CONVENTIONS), header, None);
    }
}

/// No source may make a scan reread it once per header, per `$`, or per link
/// of a call chain, or recurse once per link. A reader without a bound takes
/// minutes on these or overflows its stack; the limit is far above what a
/// bounded one needs.
#[test]
fn hostile_sources_read_in_bounded_time() {
    const COPIES: usize = 30_000;
    const LIMIT: Duration = Duration::from_secs(20);
    let signs = "$".repeat(COPIES * 4);
    let sources = [
        ("unclosed type parameters", "class A<\n".repeat(COPIES)),
        ("unclosed constructors", "class A(\n".repeat(COPIES)),
        ("unclosed annotations", "class A @B(\n".repeat(COPIES)),
        (
            "headers inside headers",
            "class A:class A,\n".repeat(COPIES),
        ),
        (
            "a dollar run one short",
            format!("val s = {signs}$\"{signs} {}\"\n", "x".repeat(COPIES * 8)),
        ),
        (
            "a long member chain",
            format!("fun f() {{\n    a{}()\n}}\n", ".b".repeat(COPIES)),
        ),
        (
            "a long call chain",
            format!("fun f() {{\n    a{}\n}}\n", ".b()".repeat(COPIES)),
        ),
    ];
    for (label, body) in sources {
        for tail in ["", BROKEN_TAIL] {
            let source = format!("import java.net.Socket\n{body}{tail}");
            let started = Instant::now();
            assert_one_context(&kotlin(&source, CONVENTIONS), label, None);
            let elapsed = started.elapsed();
            assert!(elapsed < LIMIT, "{label} took {elapsed:?}");
        }
    }
}

/// An import alias binds the plugin type and its target by their new names.
/// Only the tree tier resolves an alias; the line scan reads names as written.
#[cfg(feature = "ts-kotlin")]
#[test]
fn tree_tier_resolves_an_aliased_plugin() {
    let source = concat!(
        "import org.gradle.api.Plugin as GradlePlugin\n",
        "import org.gradle.api.Project as Build\n",
        "import java.net.Socket\n",
        "class Conventions : GradlePlugin<Build>\n",
    );
    assert_one_context(&kotlin(source, CONVENTIONS), "aliased plugin", BUILD_HOOK);
}
