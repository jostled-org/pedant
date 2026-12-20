//! The rationales of checks that judge Rust alone.

use crate::violation::CheckRationale;

pub(in crate::checks) const FORBIDDEN_ATTRIBUTE: CheckRationale = CheckRationale {
    problem: "Silences warnings that indicate real problems. Dead code is maintenance burden. Unused variables often signal logic errors.",
    fix: "Remove dead code. Use `_` prefix for intentionally unused bindings. Address the underlying issue rather than suppressing.",
    exception: "Generated code, FFI bindings, conditional compilation.",
    llm_specific: true,
};

pub(in crate::checks) const FORBIDDEN_TYPE: CheckRationale = CheckRationale {
    problem: "Certain type patterns indicate suboptimal design. Arc<String> has double indirection. Box<dyn Error> is superseded by better alternatives.",
    fix: "Use Arc<str> instead of Arc<String>. Use thiserror or anyhow instead of Box<dyn Error>.",
    exception: "When mutation methods are needed via Arc::make_mut(), or legacy API interop.",
    llm_specific: true,
};

pub(in crate::checks) const FORBIDDEN_CALL: CheckRationale = CheckRationale {
    problem: ".unwrap() and .expect() panic on failure with no recovery. .clone() hides allocations.",
    fix: "Use `?` for propagation. Use .unwrap_or(), .unwrap_or_default() for defaults. Restructure ownership to avoid clone.",
    exception: "Human-authored code may use .unwrap() on provably infallible paths with documented invariants. Does not apply to LLM-generated code.",
    llm_specific: true,
};

pub(in crate::checks) const FORBIDDEN_MACRO: CheckRationale = CheckRationale {
    problem: "panic!/todo!/unimplemented! crash at runtime. dbg!/println! are debug artifacts that shouldn't be committed.",
    fix: "Return Result instead of panicking. Use proper logging (tracing, log) for diagnostics. Implement functionality instead of stubbing.",
    exception: "Invariant assertions for bugs (not expected failures). CLI tools where stdout is the interface.",
    llm_specific: true,
};

pub(in crate::checks) const FORBIDDEN_UNSAFE: CheckRationale = CheckRationale {
    problem: "`unsafe` bypasses Rust's safety guarantees. Memory corruption, undefined behavior, and security vulnerabilities become possible.",
    fix: "Use safe abstractions. Wrap unsafe in minimal, well-audited modules with safe public APIs.",
    exception: "FFI bindings, performance-critical code with proven safety invariants, implementing safe abstractions over unsafe primitives.",
    llm_specific: false,
};

pub(in crate::checks) const DYN_RETURN: CheckRationale = CheckRationale {
    problem: "Returning Box<dyn Trait> or Arc<dyn Trait> forces vtable dispatch on every call. The vtable lookup prevents inlining and all downstream optimizations.",
    fix: "Use enum dispatch for a closed set of types. Use `impl Trait` when the caller doesn't need to store heterogeneously. Use a generic type parameter when the concrete type varies per call site.",
    exception: "Plugin systems or FFI boundaries where the set of concrete types is truly open-ended and unknown at compile time.",
    llm_specific: true,
};

pub(in crate::checks) const DYN_PARAM: CheckRationale = CheckRationale {
    problem: "Accepting &dyn Trait or Box<dyn Trait> as a parameter forces vtable dispatch per call. The compiler cannot monomorphize or inline the callee's methods.",
    fix: "Use a generic parameter `T: Trait` or `impl Trait` to enable monomorphization. The compiler generates specialized code for each concrete type, enabling inlining.",
    exception: "When the function is called with many distinct concrete types and binary size is a concern, or when storing heterogeneous collections.",
    llm_specific: true,
};

pub(in crate::checks) const VEC_BOX_DYN: CheckRationale = CheckRationale {
    problem: "Vec<Box<dyn Trait>> incurs per-element heap allocation, vtable dispatch on every access, and scattered memory that defeats cache prefetching.",
    fix: "Use an enum wrapping the known concrete types. Elements are stored inline in the Vec with no vtable and no per-element allocation.",
    exception: "Plugin systems where concrete types are loaded at runtime and cannot be enumerated at compile time.",
    llm_specific: true,
};

pub(in crate::checks) const DYN_FIELD: CheckRationale = CheckRationale {
    problem: "A Box<dyn Trait> or Arc<dyn Trait> struct field permanently commits every method call on that field to vtable dispatch. This prevents inlining for the lifetime of the struct.",
    fix: "Make the struct generic over the trait: `struct Foo<T: Trait> { field: T }`. The compiler monomorphizes each instantiation, enabling static dispatch and inlining.",
    exception: "When the struct must hold different concrete types at different times, or when the concrete type is determined at runtime (e.g., configuration-driven).",
    llm_specific: true,
};

pub(in crate::checks) const CLONE_IN_LOOP: CheckRationale = CheckRationale {
    problem: ".clone() inside a loop body means N heap allocations where N is the iteration count. LLMs add .clone() to satisfy the borrow checker without considering the per-iteration cost. Arc/Rc clones are automatically suppressed when the type is visible (explicit type annotations or containers with Arc/Rc generic args). Type aliases that hide Arc/Rc (e.g., type MyMap = BTreeMap<Arc<str>, Arc<str>>) cannot be resolved and may cause false positives.",
    fix: "Borrow instead of cloning. Use Cow<T> for conditional ownership. Use Rc/Arc for shared ownership. Restructure to move ownership before the loop.",
    exception: "When the cloned value is mutated independently per iteration and borrowing is not possible.",
    llm_specific: true,
};

pub(in crate::checks) const DEFAULT_HASHER: CheckRationale = CheckRationale {
    problem: "HashMap/HashSet default to SipHash, designed for HashDoS resistance. SipHash is 2-5x slower than FxHash or AHash for typical keys (integers, short strings).",
    fix: "Use rustc_hash::FxHashMap for integer keys. Use ahash::AHashMap for general-purpose fast hashing. Specify the hasher explicitly: HashMap<K, V, S>.",
    exception: "When keys come from untrusted input (network, user-provided) and HashDoS resistance is required.",
    llm_specific: true,
};

pub(in crate::checks) const INLINE_TESTS: CheckRationale = CheckRationale {
    problem: "Test modules embedded in source files mix production code with test code. This inflates source files and makes test organization harder to navigate.",
    fix: "Move tests to the tests/ directory as integration tests, or to a separate test file alongside the source.",
    exception: "Small utility modules where colocated unit tests are preferred for locality.",
    llm_specific: true,
};

pub(in crate::checks) const GENERIC_NAMING: CheckRationale = CheckRationale {
    problem: "LLMs generate generic names like `tmp`, `data`, `val` because training data is saturated with them. System prompt rules like 'use descriptive names' compete with this statistical bias and lose.",
    fix: "Use domain-specific names that describe what the value represents: `user_id` not `val`, `retry_count` not `tmp`, `response_body` not `data`.",
    exception: "Small utility functions (fewer than 2 generic names) where short names are conventional.",
    llm_specific: true,
};

pub(in crate::checks) const LET_UNDERSCORE_RESULT: CheckRationale = CheckRationale {
    problem: "Silently discarding a Result hides errors that surface only in production.",
    fix: "Handle the error with `?`, `match`, or `if let Err`; or use `.expect()` with a reason if the error is truly impossible.",
    exception: "`write!`/`writeln!` to a `String` binding — fmt::Write for String is infallible.",
    llm_specific: true,
};

pub(in crate::checks) const MODULE_ROOT_DEFINITIONS: CheckRationale = CheckRationale {
    problem: "Module-root files should only wire the module tree together with declarations and re-exports. Defining types, functions, or impls in them buries real logic in the file that is supposed to be a table of contents, and creates a decomposed-facade ambiguity with sibling module files.",
    fix: "Move the definition into a dedicated module file and re-export it from the root with `pub use`.",
    exception: "None. A module root is for declarations and re-exports; definitions belong in leaf modules.",
    llm_specific: false,
};

pub(in crate::checks) const ITEM_VISIBILITY_POLICY: CheckRationale = CheckRationale {
    problem: "Some items must keep an exact visibility to preserve an architectural boundary — a type sealed to its module, an API kept crate-internal. A drift to `pub`, a rename, a duplicate, or a wrong item kind silently widens or breaks that boundary.",
    fix: "Restore the item to the configured visibility, or update the policy in `.pedant.toml` if the boundary intentionally changed.",
    exception: "None. The policy is an explicit, per-item contract; change the contract rather than ignore it.",
    llm_specific: false,
};

pub(in crate::checks) const FEATURE_BOUNDARY: CheckRationale = CheckRationale {
    problem: "Dev-only or test-support features must stay sealed: enabled by no default feature, and reachable only through dev-dependency edges. A normal or build edge — or a default-feature chain — that enables such a feature leaks test scaffolding into production builds.",
    fix: "Move the feature-enabling dependency to `[dev-dependencies]`, drop it from default features, or stop requesting the feature on normal/build edges.",
    exception: "None. Change the boundary rule if the feature is intentionally public.",
    llm_specific: false,
};

pub(in crate::checks) const FLAT_MODULE_FAMILY: CheckRationale = CheckRationale {
    problem: "A configured module family must live below a single directory module. A `prefix.rs`, `prefix_*.rs`, or `prefix_*/` sitting flat beside its package directory scatters the family across the parent, obscuring that the members form one cohesive unit.",
    fix: "Move the member below the configured package directory (e.g. `parent/package_root/`).",
    exception: "None. Keep a prefixed family under its one package directory.",
    llm_specific: false,
};

pub(in crate::checks) const CONFLICTING_MODULE_ROOT: CheckRationale = CheckRationale {
    problem: "A `<stem>.rs` file beside a `<stem>/` directory gives a module two possible roots. The convention is directory modules rooted at `<stem>/mod.rs`; the stray sibling file recreates a decomposed-facade/root ambiguity that hides where the module actually lives.",
    fix: "Fold the `<stem>.rs` contents into `<stem>/mod.rs` and delete the sibling file.",
    exception: "None. Pick one module-root form per module.",
    llm_specific: false,
};

pub(in crate::checks) const UNGATED_TEST_API: CheckRationale = CheckRationale {
    problem: "A test-only helper (e.g. `*_for_tests`) compiled into production `src/` without a feature gate ships test scaffolding to every consumer, widening the API surface and inviting misuse in non-test code.",
    fix: "Move the item behind `#[cfg(feature = \"test-support\")]` (on the item or an enclosing module), or relocate it into a test module.",
    exception: "None. Test-only APIs belong behind the configured feature; adjust the naming pattern or feature in config if the convention differs.",
    llm_specific: false,
};

pub(in crate::checks) const SCATTERED_INHERENT_IMPL: CheckRationale = CheckRationale {
    problem: "A type whose own API is spread across files has no single place to read what it does. It also hides god-objects: a per-file method ceiling counts only the slice in front of it, so splitting an `impl` in two silences the ceiling while the type keeps every method it had.",
    fix: "Gather the type's inherent impls into the file that defines it, or split the type itself so each file owns a type with its own responsibility.",
    exception: "Impls that never coexist in one build — platform or feature `#[cfg]` splits — are already excluded.",
    llm_specific: false,
};
