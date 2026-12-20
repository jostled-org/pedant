//! Which declarations other files can see, what a script is, and where the
//! code around a site makes it stand or fall.

use crate::kotlin_idioms::raised;

/// Each spelling of a value that changes in place, as a type and as a call.
const MUTABLE_TYPES: &[&str] = &[
    "MutableList<A>",
    "MutableStateFlow<A>",
    "ArrayList<A>",
    "HashMap<A, A>",
    "HashSet<A>",
    "LinkedHashMap<A, A>",
];
const MUTABLE_CALLS: &[&str] = &[
    "mutableListOf",
    "mutableMapOf",
    "mutableSetOf",
    "arrayListOf",
    "hashMapOf",
    "hashSetOf",
    "linkedMapOf",
    "MutableStateFlow",
    "MutableSharedFlow",
    "MutableLiveData",
    "mutableStateOf",
    "mutableStateListOf",
    "mutableStateMapOf",
    "ArrayList",
    "HashMap",
    "HashSet",
    "LinkedHashMap",
];

pub(crate) fn every_mutable_spelling_is_read() {
    let typed = MUTABLE_TYPES
        .iter()
        .map(|spelled| format!("val a: {spelled} = b()\n"));
    let called = MUTABLE_CALLS
        .iter()
        .map(|made| format!("val a = {made}<A>()\n"));
    for source in typed.chain(called) {
        let found = raised("exposed-mutable-state", "A.kt", &source);
        assert_eq!(found, [(1, 1, String::from("a"))], "{source}");
    }
}

/// Declarations no other file can see, or whose type is settled elsewhere. `D`
/// stands for the declaration.
const OUT_OF_SIGHT: &[&str] = &[
    "private class A { D }",
    "private object A { D }",
    "class A { private companion object { D } }",
    "private interface A { class B { D } }",
    "enum class A { B { D } }",
    "val a = object : A { D }",
    "fun a() { D }",
    "class A { init { D } }",
    "class A { private D }",
    "class A { override D }",
    "actual D",
    "actual class A { actual D }",
];

const IN_SIGHT: &[&str] = &[
    "D",
    "internal D",
    "expect D",
    "class A { D }",
    "object A { D }",
    "class A { companion object { D } }",
    "enum class A { B; D }",
];

/// A declaration of each check that asks who can see it.
const SEEN: &[(&str, &str)] = &[
    ("exposed-mutable-state", "val z: MutableList<Z> = y()"),
    ("tuple-return", "val z: Pair<Z, Z> = y()"),
    ("tuple-return", "fun z(): Pair<Z, Z> = y()"),
];

pub(crate) fn only_a_visible_declaration_is_judged() {
    for (code, declared) in SEEN {
        for (shapes, count) in [(IN_SIGHT, 1), (OUT_OF_SIGHT, 0)] {
            for shape in shapes {
                let source = format!("{}\n", shape.replace('D', declared));
                let found = raised(code, "A.kt", &source).len();
                assert_eq!(found, count, "{code}: {source}");
            }
        }
    }
    let function = "fun a(): MutableList<A> = b()\n";
    assert_eq!(raised("exposed-mutable-state", "A.kt", function), []);
}

/// No file can see a declaration in a script, and a script's own code is its
/// `main`.
pub(crate) fn a_script_exposes_nothing_and_is_its_own_main() {
    for path in ["build.gradle.kts", "a/b.kts"] {
        for (code, declared) in SEEN {
            for source in [
                format!("{declared}\n"),
                format!("class A {{ {declared} }}\n"),
            ] {
                assert_eq!(raised(code, path, &source), [], "{path}: {source}");
            }
        }
        for (source, count) in [
            ("runBlocking { a() }\n", 0),
            ("val a = runBlocking { b() }\n", 0),
            ("if (a) { b { runBlocking { c() } } }\n", 0),
            ("fun a() { runBlocking { b() } }\n", 1),
            ("val a get() = runBlocking { b() }\n", 1),
            ("var a = 1\n  set(b) { runBlocking { c() } }\n", 1),
            ("class A { val a = runBlocking { b() } }\n", 1),
            ("class A(val a: B = runBlocking { b() })\n", 1),
            ("object A : B(runBlocking { c() })\n", 1),
            ("enum class A { B; val a = runBlocking { b() } }\n", 1),
        ] {
            let found = raised("run-blocking", path, source).len();
            assert_eq!(found, count, "{path}: {source}");
        }
        assert_eq!(raised("not-null-assertion", path, "a!!.b()\n").len(), 1);
    }
    let initializer = "val a = runBlocking { b() }\n";
    assert_eq!(raised("run-blocking", "A.kt", initializer).len(), 1);
}

/// Places where an injector or a caller chooses the dispatcher, and near
/// misses that fix it.
const REPLACEABLE: &[&str] = &[
    "@Provides fun a(): D = Dispatchers.IO",
    "@[Singleton Provides] fun a(): D = Dispatchers.IO",
    "@[Provides Singleton] fun a(): D = Dispatchers.IO",
    "@[Named(\"a\") dagger.Provides] fun a(): D = Dispatchers.IO",
    "@Provides val a: D = Dispatchers.IO",
    "val a: D @Provides get() = Dispatchers.IO",
    "@get:Provides val a: D get() = Dispatchers.IO",
    "@get:Provides val a: D\n  get() = Dispatchers.IO",
    "@Provides val a: D\n  // why\n  get() = Dispatchers.IO",
    "@Provides var a: D\n  get() = b\n  set(c) { d(Dispatchers.IO) }",
    "fun a(b: D = Dispatchers.IO) {}",
    "fun a(b: () -> D = { Dispatchers.IO }) {}",
    "fun a(b: () -> D = fun(): D { return Dispatchers.IO }) {}",
    "fun a(b: B = object : B { fun c() = Dispatchers.IO }) {}",
];
const FIXED: &[&str] = &[
    "val a: D get() = Dispatchers.IO",
    "@Provides val a: D = b()\n  val c: D\n  get() = Dispatchers.IO",
    "@Provides fun b() {}\n  val c: D\n  get() = Dispatchers.IO",
    "@ProvidesNot fun a(): D = Dispatchers.IO",
];

pub(crate) fn a_dispatcher_is_judged_where_nothing_can_replace_it() {
    for (sources, count) in [(REPLACEABLE, 0), (FIXED, 1)] {
        for declared in sources {
            for source in [
                format!("class A {{\n  {declared}\n}}\n"),
                format!("{declared}\n"),
            ] {
                let found = raised("hardcoded-dispatcher", "A.kt", &source).len();
                assert_eq!(found, count, "{source}");
            }
        }
    }
}
