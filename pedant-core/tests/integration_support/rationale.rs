//! The rationale of each check, as `pedant explain` prints it.

use pedant_core::checks::{ALL_CHECKS, lookup_rationale};

/// A check's code, then its problem, fix, and exception, and whether the check
/// targets code an LLM writes.
type Rationale = (&'static str, &'static str, &'static str, &'static str, bool);

/// Every check the catalog held before the rationales moved out of it, copied
/// from `pedant explain`. It is stated here, never regenerated, so a text lost
/// or changed on the way fails.
const GOLDEN: &[Rationale] = &[
    (
        "max-depth",
        "Deeply nested code is hard to read, test, and modify. Each nesting level adds cognitive load. Bugs hide in deep branches.",
        "Extract functions, use early returns, flatten with guard clauses.",
        "Complex parsers or state machines may need deeper nesting locally.",
        false,
    ),
    (
        "nested-if",
        "Conditional-in-conditional creates combinatorial complexity. A 2-branch if inside a 3-branch match is 6 paths. Hard to ensure all paths are tested.",
        "Use tuple patterns `match (a, b) { ... }`, match guards `Some(x) if x > 0 => ...`, or extract to functions.",
        "None. Refactoring is always possible.",
        false,
    ),
    (
        "if-in-match",
        "Conditional-in-conditional creates combinatorial complexity. A 2-branch if inside a 3-branch match is 6 paths. Hard to ensure all paths are tested.",
        "Use tuple patterns `match (a, b) { ... }`, match guards `Some(x) if x > 0 => ...`, or extract to functions.",
        "None. Refactoring is always possible.",
        false,
    ),
    (
        "nested-match",
        "Conditional-in-conditional creates combinatorial complexity. A 2-branch if inside a 3-branch match is 6 paths. Hard to ensure all paths are tested.",
        "Use tuple patterns `match (a, b) { ... }`, match guards `Some(x) if x > 0 => ...`, or extract to functions.",
        "None. Refactoring is always possible.",
        false,
    ),
    (
        "match-in-if",
        "Conditional-in-conditional creates combinatorial complexity. A 2-branch if inside a 3-branch match is 6 paths. Hard to ensure all paths are tested.",
        "Use tuple patterns `match (a, b) { ... }`, match guards `Some(x) if x > 0 => ...`, or extract to functions.",
        "None. Refactoring is always possible.",
        false,
    ),
    (
        "else-chain",
        "Long if/else if/else if chains are unordered match arms in disguise. Easy to miss cases, hard to verify exhaustiveness.",
        "Use `match` on boolean tuples. Precedence becomes explicit, compiler checks exhaustiveness.",
        "None. Any boolean chain can be refactored to a tuple match.",
        false,
    ),
    (
        "forbidden-attribute",
        "Silences warnings that indicate real problems. Dead code is maintenance burden. Unused variables often signal logic errors.",
        "Remove dead code. Use `_` prefix for intentionally unused bindings. Address the underlying issue rather than suppressing.",
        "Generated code, FFI bindings, conditional compilation.",
        true,
    ),
    (
        "forbidden-type",
        "Certain type patterns indicate suboptimal design. Arc<String> has double indirection. Box<dyn Error> is superseded by better alternatives.",
        "Use Arc<str> instead of Arc<String>. Use thiserror or anyhow instead of Box<dyn Error>.",
        "When mutation methods are needed via Arc::make_mut(), or legacy API interop.",
        true,
    ),
    (
        "forbidden-call",
        ".unwrap() and .expect() panic on failure with no recovery. .clone() hides allocations.",
        "Use `?` for propagation. Use .unwrap_or(), .unwrap_or_default() for defaults. Restructure ownership to avoid clone.",
        "Human-authored code may use .unwrap() on provably infallible paths with documented invariants. Does not apply to LLM-generated code.",
        true,
    ),
    (
        "forbidden-macro",
        "panic!/todo!/unimplemented! crash at runtime. dbg!/println! are debug artifacts that shouldn't be committed.",
        "Return Result instead of panicking. Use proper logging (tracing, log) for diagnostics. Implement functionality instead of stubbing.",
        "Invariant assertions for bugs (not expected failures). CLI tools where stdout is the interface.",
        true,
    ),
    (
        "forbidden-else",
        "`else` creates implicit branches. `match` makes all branches explicit and compiler-checked.",
        "Use `match` for multi-way branches. Use early return with guard clauses instead of if/else.",
        "This is a style preference. Clippy recommends if/else for simple boolean conditions (match_bool lint). Disable with `forbid_else = false` if you disagree.",
        false,
    ),
    (
        "forbidden-unsafe",
        "`unsafe` bypasses Rust's safety guarantees. Memory corruption, undefined behavior, and security vulnerabilities become possible.",
        "Use safe abstractions. Wrap unsafe in minimal, well-audited modules with safe public APIs.",
        "FFI bindings, performance-critical code with proven safety invariants, implementing safe abstractions over unsafe primitives.",
        false,
    ),
    (
        "dyn-return",
        "Returning Box<dyn Trait> or Arc<dyn Trait> forces vtable dispatch on every call. The vtable lookup prevents inlining and all downstream optimizations.",
        "Use enum dispatch for a closed set of types. Use `impl Trait` when the caller doesn't need to store heterogeneously. Use a generic type parameter when the concrete type varies per call site.",
        "Plugin systems or FFI boundaries where the set of concrete types is truly open-ended and unknown at compile time.",
        true,
    ),
    (
        "dyn-param",
        "Accepting &dyn Trait or Box<dyn Trait> as a parameter forces vtable dispatch per call. The compiler cannot monomorphize or inline the callee's methods.",
        "Use a generic parameter `T: Trait` or `impl Trait` to enable monomorphization. The compiler generates specialized code for each concrete type, enabling inlining.",
        "When the function is called with many distinct concrete types and binary size is a concern, or when storing heterogeneous collections.",
        true,
    ),
    (
        "vec-box-dyn",
        "Vec<Box<dyn Trait>> incurs per-element heap allocation, vtable dispatch on every access, and scattered memory that defeats cache prefetching.",
        "Use an enum wrapping the known concrete types. Elements are stored inline in the Vec with no vtable and no per-element allocation.",
        "Plugin systems where concrete types are loaded at runtime and cannot be enumerated at compile time.",
        true,
    ),
    (
        "dyn-field",
        "A Box<dyn Trait> or Arc<dyn Trait> struct field permanently commits every method call on that field to vtable dispatch. This prevents inlining for the lifetime of the struct.",
        "Make the struct generic over the trait: `struct Foo<T: Trait> { field: T }`. The compiler monomorphizes each instantiation, enabling static dispatch and inlining.",
        "When the struct must hold different concrete types at different times, or when the concrete type is determined at runtime (e.g., configuration-driven).",
        true,
    ),
    (
        "clone-in-loop",
        ".clone() inside a loop body means N heap allocations where N is the iteration count. LLMs add .clone() to satisfy the borrow checker without considering the per-iteration cost. Arc/Rc clones are automatically suppressed when the type is visible (explicit type annotations or containers with Arc/Rc generic args). Type aliases that hide Arc/Rc (e.g., type MyMap = BTreeMap<Arc<str>, Arc<str>>) cannot be resolved and may cause false positives.",
        "Borrow instead of cloning. Use Cow<T> for conditional ownership. Use Rc/Arc for shared ownership. Restructure to move ownership before the loop.",
        "When the cloned value is mutated independently per iteration and borrowing is not possible.",
        true,
    ),
    (
        "default-hasher",
        "HashMap/HashSet default to SipHash, designed for HashDoS resistance. SipHash is 2-5x slower than FxHash or AHash for typical keys (integers, short strings).",
        "Use rustc_hash::FxHashMap for integer keys. Use ahash::AHashMap for general-purpose fast hashing. Specify the hasher explicitly: HashMap<K, V, S>.",
        "When keys come from untrusted input (network, user-provided) and HashDoS resistance is required.",
        true,
    ),
    (
        "mixed-concerns",
        "Disconnected type groups in a single file indicate mixed concerns. Types that share no fields, trait bounds, or function signatures belong in separate modules.",
        "Split the file along connected components. Each group of related types becomes its own module.",
        "Re-export modules or files that intentionally collect small, independent items (e.g., error enums).",
        true,
    ),
    (
        "inline-tests",
        "Test modules embedded in source files mix production code with test code. This inflates source files and makes test organization harder to navigate.",
        "Move tests to the tests/ directory as integration tests, or to a separate test file alongside the source.",
        "Small utility modules where colocated unit tests are preferred for locality.",
        true,
    ),
    (
        "generic-naming",
        "LLMs generate generic names like `tmp`, `data`, `val` because training data is saturated with them. System prompt rules like 'use descriptive names' compete with this statistical bias and lose.",
        "Use domain-specific names that describe what the value represents: `user_id` not `val`, `retry_count` not `tmp`, `response_body` not `data`.",
        "Small utility functions (fewer than 2 generic names) where short names are conventional.",
        true,
    ),
    (
        "let-underscore-result",
        "Silently discarding a Result hides errors that surface only in production.",
        "Handle the error with `?`, `match`, or `if let Err`; or use `.expect()` with a reason if the error is truly impossible.",
        "`write!`/`writeln!` to a `String` binding — fmt::Write for String is infallible.",
        true,
    ),
    (
        "high-param-count",
        "Functions with many parameters are hard to call correctly. Callers must remember argument order, and adding parameters is a breaking change at every call site.",
        "Group related parameters into a struct. Use the builder pattern for optional configuration. Split the function if parameters serve different concerns.",
        "FFI bindings that must match an external C signature.",
        true,
    ),
    (
        "long-function-body",
        "A single oversized function body concentrates many responsibilities in one scope. It resists testing, hides bugs in the middle, and is the dominant single-responsibility failure mode in AI-generated Rust. Nesting and parameter checks measure body shape, not body extent.",
        "Extract cohesive sections into named helper functions. Each function should do one job describable without the word `and`.",
        "Generated code or exhaustive `match` dispatchers where every arm is a trivial one-liner.",
        false,
    ),
    (
        "module-root-definitions",
        "Module-root files should only wire the module tree together with declarations and re-exports. Defining types, functions, or impls in them buries real logic in the file that is supposed to be a table of contents, and creates a decomposed-facade ambiguity with sibling module files.",
        "Move the definition into a dedicated module file and re-export it from the root with `pub use`.",
        "None. A module root is for declarations and re-exports; definitions belong in leaf modules.",
        false,
    ),
    (
        "item-visibility-policy",
        "Some items must keep an exact visibility to preserve an architectural boundary — a type sealed to its module, an API kept crate-internal. A drift to `pub`, a rename, a duplicate, or a wrong item kind silently widens or breaks that boundary.",
        "Restore the item to the configured visibility, or update the policy in `.pedant.toml` if the boundary intentionally changed.",
        "None. The policy is an explicit, per-item contract; change the contract rather than ignore it.",
        false,
    ),
    (
        "feature-boundary",
        "Dev-only or test-support features must stay sealed: enabled by no default feature, and reachable only through dev-dependency edges. A normal or build edge — or a default-feature chain — that enables such a feature leaks test scaffolding into production builds.",
        "Move the feature-enabling dependency to `[dev-dependencies]`, drop it from default features, or stop requesting the feature on normal/build edges.",
        "None. Change the boundary rule if the feature is intentionally public.",
        false,
    ),
    (
        "flat-module-family",
        "A configured module family must live below a single directory module. A `prefix.rs`, `prefix_*.rs`, or `prefix_*/` sitting flat beside its package directory scatters the family across the parent, obscuring that the members form one cohesive unit.",
        "Move the member below the configured package directory (e.g. `parent/package_root/`).",
        "None. Keep a prefixed family under its one package directory.",
        false,
    ),
    (
        "conflicting-module-root",
        "A `<stem>.rs` file beside a `<stem>/` directory gives a module two possible roots. The convention is directory modules rooted at `<stem>/mod.rs`; the stray sibling file recreates a decomposed-facade/root ambiguity that hides where the module actually lives.",
        "Fold the `<stem>.rs` contents into `<stem>/mod.rs` and delete the sibling file.",
        "None. Pick one module-root form per module.",
        false,
    ),
    (
        "ungated-test-api",
        "A test-only helper (e.g. `*_for_tests`) compiled into production `src/` without a feature gate ships test scaffolding to every consumer, widening the API surface and inviting misuse in non-test code.",
        "Move the item behind `#[cfg(feature = \"test-support\")]` (on the item or an enclosing module), or relocate it into a test module.",
        "None. Test-only APIs belong behind the configured feature; adjust the naming pattern or feature in config if the convention differs.",
        false,
    ),
    (
        "high-method-count",
        "A type whose inherent methods span many unrelated concerns is a god-object: maximally connected, so `mixed-concerns` stays silent, yet carrying far more than one responsibility. It is the dominant single-responsibility failure mode in large AI-generated Rust.",
        "Extract cohesive groups of methods onto collaborator types the god-object delegates to. Pure forwarders that preserve the public API are not counted.",
        "A facade that has genuinely shed its logic into collaborators and keeps only thin forwarders — those are excluded by default.",
        false,
    ),
    (
        "scattered-inherent-impl",
        "A type whose own API is spread across files has no single place to read what it does. It also hides god-objects: a per-file method ceiling counts only the slice in front of it, so splitting an `impl` in two silences the ceiling while the type keeps every method it had.",
        "Gather the type's inherent impls into the file that defines it, or split the type itself so each file owns a type with its own responsibility.",
        "Impls that never coexist in one build — platform or feature `#[cfg]` splits — are already excluded.",
        false,
    ),
    (
        "large-source-file",
        "A file that accumulates many unrelated items becomes a dumping ground: hard to navigate, review, and reason about, and a sign that distinct concerns were never split into modules. Per-function and per-type size checks miss it because each item can be small while the file as a whole is enormous.",
        "Split the file into focused modules grouped by concern, and re-export from the module root.",
        "Generated files, or a documented aggregation point with a per-path threshold override recording the rationale.",
        false,
    ),
    (
        "explicit-any",
        "`any` switches type checking off for every value it touches, and it spreads: whatever reads an `any` gets `any` back. A codebase gains it one escape hatch at a time, usually where a type was hard to write.",
        "Use `unknown` and narrow it with a check, or write the type. For a third-party gap, declare the shape you rely on.",
        "A boundary that receives truly untyped data and validates it on the next line, with a path override recording why.",
        false,
    ),
    (
        "double-assertion",
        "`x as unknown as T` tells the compiler to accept a type it has already proven wrong. It is the strongest way TypeScript offers to lie, and it hides the bug the compiler found.",
        "Fix the types so a single assertion, or none, suffices. For data from outside, check its shape at runtime and let the check narrow it.",
        "Test doubles that stand in for a large interface, kept in a test path override.",
        false,
    ),
    (
        "non-null-assertion",
        "`x!` claims a value is present without checking. When the claim is wrong the failure surfaces later and elsewhere, as an `undefined` the type said could not happen.",
        "Narrow with a check and handle the absent case, or use `??` with a real default. Change the type when the value can never be absent.",
        "None that a check and an early return cannot express.",
        false,
    ),
    (
        "ts-suppression",
        "`@ts-ignore` silences every error on the next line, including ones that appear later, and `@ts-nocheck` silences a whole file. Neither says what it hides, and neither notices when the error goes away.",
        "Fix the error. When it must stay, use `@ts-expect-error` with the reason: it fails once the error is gone.",
        "Generated files, excluded with a path override.",
        false,
    ),
    (
        "empty-catch",
        "An empty `catch` swallows every error the `try` raises, including ones nobody anticipated. A comment inside explains the intent but still swallows the error.",
        "Handle the error, rethrow it, or let it propagate. To ignore one known error, test for it and rethrow the rest.",
        "Best-effort cleanup whose failure cannot matter, kept in a path override that records why.",
        false,
    ),
    (
        "dropped-error-cause",
        "Throwing a new error from a `catch` without the caught one discards its stack and message. The report then names where the error was rethrown, not where it happened.",
        "Pass the caught error as the cause: `throw new AppError('…', { cause: error })`.",
        "None. A wrapper that wants a clean message can still carry the cause.",
        false,
    ),
    (
        "async-foreach",
        "`forEach` ignores the promise each async callback returns. The loop finishes before the work does, nothing waits for it, and a rejection escapes every surrounding `try`.",
        "Use `for…of` with `await` for sequential work, or `await Promise.all(items.map(async …))` for concurrent work.",
        "None. A deliberately unawaited fan-out should say so with `void` on each promise.",
        false,
    ),
    (
        "async-promise-executor",
        "The `Promise` constructor ignores the promise an async executor returns, so an error thrown after its first `await` never rejects the new promise. The caller waits forever or gets an unhandled rejection.",
        "Drop the `new Promise` wrapper and make the enclosing function async, or keep the executor synchronous.",
        "None.",
        false,
    ),
    (
        "json-clone",
        "A JSON round trip loses `Date`, `Map`, `Set`, `undefined`, and class identity, and it throws on cycles and `BigInt`. It also serializes the whole value to a string first.",
        "Use `structuredClone`, which keeps those types and handles cycles.",
        "Code that must also strip what JSON cannot represent, with a comment that says so.",
        false,
    ),
    (
        "nested-ternary",
        "Each nested conditional doubles the paths a reader must hold, and the operator precedence of a chain is easy to misread.",
        "Use `if` statements with early returns, a `switch`, or a lookup object.",
        "None.",
        false,
    ),
    (
        "console-log",
        "Debug output left in source writes noise to every user's console or log and may print data that was never meant to leave the process.",
        "Remove it, or route it through the project's logger. `console.warn` and `console.error` are not flagged.",
        "Command-line tools whose output is `console.log`, excluded with a path override.",
        false,
    ),
    (
        "effect-as-derived",
        "An effect that only assigns a value from others runs after the render, so the value is stale for one frame and every read of it pays a second update. Svelte cannot see the dependency at compile time.",
        "Declare the value with `$derived(expression)`, or `$derived.by(() => …)` for a body.",
        "None. An effect that also does other work is not flagged.",
        true,
    ),
    (
        "state-never-written",
        "Reactive state that is never assigned never changes, so the rune adds a signal and its tracking for a constant, and tells the reader to expect a change that never comes.",
        "Declare it with `const` and no rune. Objects and arrays are not flagged, because a method call can change them.",
        "None.",
        true,
    ),
    (
        "unbindable-prop-write",
        "A prop the parent owns is overwritten the next time the parent renders, so a local write to it is lost without warning, and the parent never learns of it.",
        "Mark the prop `$bindable()` and bind it in the parent, call a callback prop, or copy the prop into local `$state`.",
        "None.",
        true,
    ),
    (
        "store-in-component",
        "In Svelte 5 a component's own reactive values are runes. A store adds subscriptions, the `$store` prefix, and a second model of reactivity for state that `$state` and `$derived` hold directly.",
        "Use `$state` and `$derived` in the component, and a `.svelte.js` or `.svelte.ts` module for state that components share. A component's `<script module>` is not flagged.",
        "A component that subscribes to a library's store, kept in a path override that records why.",
        true,
    ),
    (
        "svelte-legacy-syntax",
        "`export let`, `$:`, `on:` directives, slots, `createEventDispatcher`, and `$$props` are the Svelte 4 model. A component that uses them runs in legacy mode, and mixing them with runes is an error.",
        "Use `$props()`, `$derived` or `$effect`, event attributes such as `onclick`, snippets with `{@render}`, callback props, and rest props.",
        "A component mid-migration, kept in a path override that records why.",
        true,
    ),
    (
        "raw-html",
        "`{@html}` inserts a string as markup with no escaping. Any part of it that a user controls can run script in the page.",
        "Render the value as text with `{value}`, or sanitize it with a vetted sanitizer before it reaches `{@html}`. A string literal is not flagged.",
        "Markup the build produces from trusted sources, kept in a path override that records why.",
        false,
    ),
];

/// Each text that the move rewrote, because it was true of Rust alone or not
/// true at all: the
/// golden row it replaces, and what the check says now.
const REWRITTEN: &[(&str, Text, &str)] = &[
    ("nested-if", Text::Problem, PATHS),
    ("if-in-match", Text::Problem, PATHS),
    ("nested-match", Text::Problem, PATHS),
    ("match-in-if", Text::Problem, PATHS),
    (
        "else-chain",
        Text::Problem,
        "A long `else if` chain is a match written as separate tests. It is easy to miss a case, and nothing checks that the chain covers them all.",
    ),
    (
        "high-param-count",
        Text::Exception,
        "A signature the code does not own: an FFI binding, or an implementation of a type from a library.",
    ),
    ("nested-if", Text::Fix, NESTED),
    ("if-in-match", Text::Fix, NESTED),
    ("nested-match", Text::Fix, NESTED),
    ("match-in-if", Text::Fix, NESTED),
    (
        "else-chain",
        Text::Fix,
        "State every case in one construct. Rust: a `match` on the compared value or on a boolean tuple, so precedence is explicit and the compiler checks exhaustiveness. Kotlin: a `when` on the subject, or one subject-less `when`. TypeScript: early returns, a `switch`, or a lookup object. Go: a `switch`, with or without a subject. Python: a `match`, or a lookup `dict`. Bash: a `case`, or an early `return`.",
    ),
    (
        "else-chain",
        Text::Exception,
        "None. One construct can state every case of a boolean chain.",
    ),
    (
        "forbidden-else",
        Text::Problem,
        "`else` creates implicit branches. An explicit form names every branch. The compiler checks that a Rust `match` covers every case, and that a Kotlin `when` does when it is an expression or its subject is an enum, a sealed type, or a `Boolean`.",
    ),
    (
        "forbidden-else",
        Text::Fix,
        "State each branch, or leave by an early return with a guard clause. Rust: `match`. Kotlin: `when`. TypeScript: an early return, or a lookup object. Go: an early return, or a `switch`. Python: an early return, or a `match`. Bash: an early `return`, or a `case`.",
    ),
    (
        "forbidden-else",
        Text::Exception,
        "This is a style preference. Clippy (`match_bool`) and the Kotlin coding conventions both prefer `if` and `else` for one boolean condition. Disable with `forbid_else = false` if you disagree.",
    ),
    (
        "mixed-concerns",
        Text::Problem,
        "Disconnected type groups in a single file indicate mixed concerns. Types that share no fields, supertypes, trait bounds, or function signatures belong in separate files.",
    ),
    (
        "mixed-concerns",
        Text::Fix,
        "Split the file along connected components, one group of related types to a file. Rust: each file is a module of its own. Kotlin: the files can stay in one package.",
    ),
    (
        "high-param-count",
        Text::Problem,
        "Functions with many parameters are hard to call correctly. Callers can swap two arguments of one type, and a new required parameter breaks every call site.",
    ),
    (
        "high-param-count",
        Text::Fix,
        "Group related parameters into one value, or split the function if they serve different concerns. Rust: a struct, with a builder for optional configuration. Kotlin: a data class. TypeScript: an options object. Go: a struct, or functional options. Python: a dataclass, or keyword-only parameters. Bash: named options that a `while` and `case` read.",
    ),
    (
        "long-function-body",
        Text::Problem,
        "A single oversized function body concentrates many responsibilities in one scope. It resists testing, hides bugs in the middle, and is a common failure mode in AI-generated code. Nesting and parameter checks measure body shape, not body extent.",
    ),
    (
        "long-function-body",
        Text::Exception,
        "Generated code or exhaustive dispatchers (`match`, `when`, `switch`, `case`) where every arm is a trivial one-liner.",
    ),
    (
        "high-method-count",
        Text::Problem,
        "A type whose own methods span many unrelated concerns is a god-object. No check of how types connect can see it, because it is one type. It is a common failure mode in large AI-generated code.",
    ),
    (
        "large-source-file",
        Text::Fix,
        "Split the file into focused modules grouped by concern. Rust: submodules, re-exported from the module root with `pub use`. Kotlin: files of one package, each named for what it holds. TypeScript and Python: one module per concern, imported where it is used. Go: files of one package, each named for what it holds. Bash: a library for each concern, read with `source`.",
    ),
];

/// What is wrong with a conditional in a conditional.
const PATHS: &str = "Conditional-in-conditional creates combinatorial complexity. Two independent conditions make up to four paths, three make eight, and it is hard to see which ones a test covers.";

/// The alternatives to a conditional in a conditional.
const NESTED: &str = "Decide once over the combined conditions, or extract a function. Rust: a tuple `match (a, b) { ... }`, or a match guard `Some(x) if x > 0 => ...`. Kotlin: one subject-less `when`, or a guard condition `is X if x.ok -> ...`. TypeScript and Go: early returns, or one condition with `&&`. Python: a `match` on a tuple, or a guard `case X if ...`. Bash: one `[[ ... && ... ]]`, or an early `return`.";

/// A part of a rationale.
#[derive(Clone, Copy, PartialEq)]
enum Text {
    Problem,
    Fix,
    Exception,
}

/// What the check of a golden row says in one text: the rewrite, or else the
/// golden.
fn stated(&(code, problem, fix, exception, _): &Rationale, text: Text) -> &'static str {
    let golden = match text {
        Text::Problem => problem,
        Text::Fix => fix,
        Text::Exception => exception,
    };
    REWRITTEN
        .iter()
        .find(|(rewritten, part, _)| *rewritten == code && *part == text)
        .map_or(golden, |(_, _, now)| now)
}

pub(crate) fn every_rationale_matches_the_golden() {
    for row in GOLDEN {
        let &(code, .., llm_specific) = row;
        let found = lookup_rationale(code).unwrap_or_else(|| panic!("no check `{code}`"));
        assert_eq!(found.problem, stated(row, Text::Problem), "{code}");
        assert_eq!(found.fix, stated(row, Text::Fix), "{code}");
        assert_eq!(found.exception, stated(row, Text::Exception), "{code}");
        assert_eq!(found.llm_specific, llm_specific, "{code}");
        let listed = ALL_CHECKS
            .iter()
            .find(|check| check.code == code)
            .unwrap_or_else(|| panic!("`{code}` is not listed"));
        assert_eq!(listed.llm_specific, llm_specific, "{code}");
    }
}
