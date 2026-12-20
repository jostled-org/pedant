//! Each Go check fires on its pattern and stays quiet on the near misses beside
//! it.

use crate::source_style::{SiteRow, assert_covers, assert_messages, assert_sites, judged, stated};

const DISCARDED: &[SiteRow] = &[
    (
        "discarded-error",
        "package a\nfunc f() {\n\t_ = g()\n\t_ = s.x.Close()\n\t_ = func() error { return nil }()\n}\n",
        &[(3, 2, "g"), (4, 2, "s.x.Close"), (5, 2, "func")],
    ),
    (
        "discarded-error",
        "package a\nimport (\n\t\"os\"\n\tjs \"encoding/json\"\n\t\"net/url\"\n)\nfunc f() {\n\tv, _ := js.Marshal(x)\n\turl, _ := url.Parse(y)\n\tvar b, _ = os.ReadFile(z)\n\tos.Remove(z)\n}\nvar c, _ = os.Getwd()\n",
        &[
            (8, 2, "js.Marshal"),
            (9, 2, "url.Parse"),
            (10, 6, "os.ReadFile"),
            (11, 2, "os.Remove"),
            (13, 5, "os.Getwd"),
        ],
    ),
    // Each blank of a paired assignment drops its own value.
    (
        "discarded-error",
        "package a\nfunc f() { x, _ = 1, g() }\n",
        &[(2, 12, "g")],
    ),
    // Nothing says these give an error.
    (
        "discarded-error",
        "package a\nimport \"os\"\nfunc f() {\n\tv, _ := g()\n\tv, _ := m[x]\n\tv, _ := os.LookupEnv(x)\n\t_, err := os.ReadFile(x)\n\tg()\n\t_ = x\n\t_ = x.(T)\n\t_ = recover()\n\t_ = len(x)\n\t_ = int(x)\n}\n",
        &[],
    ),
    // A compile-time check, a conversion, and a value whose stated type is
    // not `error`.
    (
        "discarded-error",
        "package a\nvar _ I = (*T)(nil)\nfunc f() {\n\t_ = (*T)(x)\n\tvar _ I = g()\n}\n",
        &[],
    ),
    // A `var` with no type drops what the call gives, as `_ =` does.
    (
        "discarded-error",
        "package a\nimport \"os\"\nvar _ = g()\nfunc f() {\n\tvar _ = os.Remove(x)\n\tvar _ error = h()\n}\n",
        &[(3, 5, "g"), (5, 6, "os.Remove"), (6, 6, "h")],
    ),
    // This file says what they give.
    (
        "discarded-error",
        "package a\ntype T int\nfunc g() int { return 1 }\nfunc h() error { return nil }\nfunc f() {\n\t_ = g()\n\t_ = T(x)\n\t_ = h()\n}\n",
        &[(8, 2, "h")],
    ),
    // `os` is a local value, and `json` another package.
    (
        "discarded-error",
        "package a\nimport \"os\"\nimport \"x/json\"\nfunc f(os O) {\n\tos.Remove(x)\n\tv, _ := json.Marshal(x)\n}\n",
        &[],
    ),
    (
        "discarded-error",
        "package a\nimport \"os\"\nfunc f() {\n\t{\n\t\tos := g()\n\t\tos.Remove(x)\n\t}\n\tos.Remove(x)\n}\n",
        &[(8, 2, "os.Remove")],
    ),
    // A deferred `Close` has no caller to return to.
    (
        "discarded-error",
        "package a\nimport \"os\"\nfunc f() {\n\tdefer func() { _ = g.Close() }()\n\tdefer os.Remove(x)\n\tdefer func() { _ = g.Flush() }()\n\tgo func() { _ = g.Close() }()\n}\n",
        &[(6, 17, "g.Flush"), (7, 14, "g.Close")],
    ),
];

const GOROUTINES: &[SiteRow] = &[
    (
        "unstoppable-goroutine",
        "package a\nfunc f() {\n\tgo func() { for { g() } }()\n\tgo func() { for ; ; { g() } }()\n\tgo func() { for i := 0; ; i++ { g() } }()\n}\n",
        &[(3, 2, "go func"), (4, 2, "go func"), (5, 2, "go func")],
    ),
    (
        "unstoppable-goroutine",
        "package a\nfunc run() { for { g() } }\nfunc f() { go run() }\n",
        &[(3, 12, "go run")],
    ),
    (
        "unstoppable-goroutine",
        "package a\nfunc (s *S) run() { for { g() } }\nfunc (t T) run() { }\nfunc (s *S) f(t T) {\n\tgo s.run()\n\tgo t.run()\n\tu := &S{}\n\tgo u.run()\n\tgo v.run()\n}\n",
        &[(5, 2, "go s.run"), (8, 2, "go u.run")],
    ),
    // A `break` in a `select` or an inner loop leaves only that.
    (
        "unstoppable-goroutine",
        "package a\nfunc f() {\n\tgo func() { for { select { case <-c: break } } }()\n\tgo func() { for { for { break } } }()\n\tgo func() { for { x(func() { return }) } }()\n\tgo func() { for { l: for { break l } } }()\n}\n",
        &[
            (3, 2, "go func"),
            (4, 2, "go func"),
            (5, 2, "go func"),
            (6, 2, "go func"),
        ],
    ),
    (
        "unstoppable-goroutine",
        "package a\nimport (\n\t\"log\"\n\t\"os\"\n\t\"runtime\"\n)\nfunc f() {\n\tgo func() { for { select { case <-c: return } } }()\n\tgo func() { for { if x { break } } }()\n\tgo func() { l: for { select { case <-c: break l } } }()\n\tgo func() { l: for { for { break l } } }()\n\tgo func() { for { for { if x { return } } } }()\n\tgo func() { for { goto done }; done: }()\n\tgo func() { for { panic(x) } }()\n\tgo func() { for { os.Exit(1) } }()\n\tgo func() { for { log.Fatal(x) } }()\n\tgo func() { for { log.Fatalf(x) } }()\n\tgo func() { for { runtime.Goexit() } }()\n}\n",
        &[],
    ),
    (
        "unstoppable-goroutine",
        "package a\nfunc f() {\n\tgo func() { for range c { g() } }()\n\tgo func() { for x { g() } }()\n\tgo func() { for i := 0; i < 3; i++ { g() } }()\n\tfor { g() }\n\tgo other()\n\tgo func() { x := func() { for { } } }()\n\trun := func() { }\n\tgo run()\n}\nfunc run() { for { } }\n",
        &[],
    ),
];

const PANICS: &[SiteRow] = &[
    (
        "library-panic",
        "package a\nfunc f() {\n\tpanic(\"x\")\n\tgo func() { panic(y) }()\n}\nvar g = func() { panic(z) }\n",
        &[(3, 2, "panic"), (4, 14, "panic"), (6, 18, "panic")],
    ),
    (
        "library-panic",
        "package main\nfunc f() { panic(\"x\") }\n",
        &[],
    ),
    (
        "library-panic",
        "package a\nfunc MustF() { panic(x) }\nfunc mustF() { panic(x) }\nfunc init() { panic(x) }\nfunc (s S) MustG() { panic(x) }\n",
        &[],
    ),
    // A method named `init` is no package initializer.
    (
        "library-panic",
        "package a\nfunc (s S) init() { panic(x) }\n",
        &[(2, 21, "panic")],
    ),
    // It passes on a panic, and starts none.
    (
        "library-panic",
        "package a\nfunc f() {\n\tdefer func() {\n\t\tif r := recover(); r != nil { g(); panic(r) }\n\t\tv := recover()\n\t\tpanic(fmt.Sprintf(\"%v\", v))\n\t}()\n}\n",
        &[],
    ),
    (
        "library-panic",
        "package a\nfunc f() {\n\tr := g()\n\tpanic(r)\n}\nfunc h() { r := recover() }\n",
        &[(4, 2, "panic")],
    ),
    // The name is this file's own.
    (
        "library-panic",
        "package a\nfunc panic(x int) { }\nfunc f() { panic(1) }\n",
        &[],
    ),
    (
        "library-panic",
        "package a\nfunc f(panic func()) { panic(); s.panic() }\n",
        &[],
    ),
];

const CONTEXTS: &[SiteRow] = &[
    (
        "stored-context",
        "package a\nimport \"context\"\ntype S struct {\n\tctx context.Context\n\ta, b context.Context\n}\n",
        &[(4, 2, "ctx"), (5, 2, "a"), (5, 5, "b")],
    ),
    (
        "stored-context",
        "package a\nimport c \"context\"\ntype S struct { c.Context }\nfunc f() { type T struct { ctx c.Context } }\nvar v struct { ctx *c.Context }\n",
        &[(3, 17, "Context"), (4, 28, "ctx"), (5, 16, "ctx")],
    ),
    (
        "stored-context",
        "package a\nimport \"context\"\ntype S struct {\n\tcancel context.CancelFunc\n\tnext func(ctx context.Context)\n}\ntype I interface { context.Context }\nfunc f(ctx context.Context) { }\n",
        &[],
    ),
    (
        "stored-context",
        "package a\nimport \"x/context\"\ntype S struct { ctx context.Context }\n",
        &[],
    ),
];

#[test]
fn each_go_check_fires_on_its_pattern() {
    assert_sites("a.go", DISCARDED);
    assert_sites("a.go", GOROUTINES);
    assert_sites("a.go", PANICS);
    assert_sites("a.go", CONTEXTS);
}

/// A test may drop an error, leak a goroutine, and panic. It may not store a
/// context.
#[test]
fn go_tests_keep_only_the_context_check() {
    let source = "package a\nimport \"context\"\ntype S struct { ctx context.Context }\nfunc f() {\n\t_ = g()\n\tgo func() { for { } }()\n\tpanic(x)\n}\n";
    let config = crate::source_style::configured(
        "check_discarded_error = true\ncheck_unstoppable_goroutine = true\ncheck_library_panic = true\ncheck_stored_context = true\ncheck_nested_if = true\n",
    );
    let codes = |path| -> Vec<String> {
        stated(&judged(path, source, &config).violations)
            .iter()
            .map(|(_, _, code, _)| String::from(*code))
            .collect()
    };
    assert_eq!(codes("a_test.go"), ["stored-context"]);
    assert_eq!(
        codes("a.go"),
        [
            "stored-context",
            "discarded-error",
            "unstoppable-goroutine",
            "library-panic"
        ]
    );
}

const MESSAGES: &[(&str, &str, &str)] = &[
    (
        "discarded-error",
        "package a\nfunc f() { _ = g() }\n",
        "`g` may fail here and nothing records it, return the error wrapped with `%w`, handle it, or log it at the boundary that owns the policy",
    ),
    (
        "unstoppable-goroutine",
        "package a\nfunc f() { go func() { for { } }() }\n",
        "`go func` loops with no way out, select on `ctx.Done()`, range over a channel that its owner closes, or run the loop in the caller",
    ),
    (
        "library-panic",
        "package a\nfunc f() { panic(x) }\n",
        "`panic` ends the program of whoever calls this package, return an error, add a `Must` variant beside one that does, or check the value where it enters",
    ),
    (
        "stored-context",
        "package a\nimport \"context\"\ntype S struct { ctx context.Context }\n",
        "`ctx` keeps a context after the call it belongs to, pass it as the first parameter of each method, or keep only a `CancelFunc`",
    ),
];

#[test]
fn each_go_message_is_exact() {
    assert_messages("src/a.go", MESSAGES);
    assert_covers("go", MESSAGES);
}
