//! Every check: its code, its category, and which rationale it has.

use std::sync::Arc;

use super::define::define_checks;
use super::rationale::{bash, exceptions, go, kotlin, python, rust, script, shared, svelte};

/// Structured detail carried by an `item-visibility-policy` finding, surfaced
/// as `subject`/`expected`/`observed` in JSON output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityDetail {
    /// The configured item name.
    pub subject: Arc<str>,
    /// The visibility the policy requires.
    pub expected: Arc<str>,
    /// The observed visibility, or `missing`/`duplicate`/`wrong-kind`.
    pub observed: Arc<str>,
}

define_checks! {
    MaxDepth => {
        code: "max-depth",
        description: "Excessive nesting depth",
        category: "nesting",
        rationale: shared::MAX_DEPTH,
    },
    NestedIf => {
        code: "nested-if",
        description: "If nested inside if",
        category: "nesting",
        rationale: shared::NESTED_CONDITIONAL,
    },
    IfInMatch => {
        code: "if-in-match",
        description: "If inside match arm",
        category: "nesting",
        rationale: shared::NESTED_CONDITIONAL,
    },
    NestedMatch => {
        code: "nested-match",
        description: "Match nested inside match",
        category: "nesting",
        rationale: shared::NESTED_CONDITIONAL,
    },
    MatchInIf => {
        code: "match-in-if",
        description: "Match inside if branch",
        category: "nesting",
        rationale: shared::NESTED_CONDITIONAL,
    },
    ElseChain => {
        code: "else-chain",
        description: "Long if/else if chain",
        category: "nesting",
        rationale: shared::ELSE_CHAIN,
    },
    ForbiddenAttribute { pattern: Arc<str> } => {
        code: "forbidden-attribute",
        description: "Forbidden attribute pattern",
        category: "forbid_attributes",
        rationale: rust::FORBIDDEN_ATTRIBUTE,
    },
    ForbiddenType { pattern: Arc<str> } => {
        code: "forbidden-type",
        description: "Forbidden type pattern",
        category: "forbid_types",
        rationale: rust::FORBIDDEN_TYPE,
    },
    ForbiddenCall { pattern: Arc<str> } => {
        code: "forbidden-call",
        description: "Forbidden method call pattern",
        category: "forbid_calls",
        rationale: rust::FORBIDDEN_CALL,
    },
    ForbiddenMacro { pattern: Arc<str> } => {
        code: "forbidden-macro",
        description: "Forbidden macro pattern",
        category: "forbid_macros",
        rationale: rust::FORBIDDEN_MACRO,
    },
    ForbiddenElse => {
        code: "forbidden-else",
        description: "Use of `else` keyword (style preference)",
        category: "forbid_else",
        rationale: shared::FORBIDDEN_ELSE,
    },
    ForbiddenUnsafe => {
        code: "forbidden-unsafe",
        description: "Use of `unsafe` keyword",
        category: "forbid_unsafe",
        rationale: rust::FORBIDDEN_UNSAFE,
    },
    DynReturn => {
        code: "dyn-return",
        description: "Dynamic dispatch in return type (`Box<dyn T>`, `Arc<dyn T>`)",
        category: "dispatch",
        rationale: rust::DYN_RETURN,
    },
    DynParam => {
        code: "dyn-param",
        description: "Dynamic dispatch in function parameter (`&dyn T`, `Box<dyn T>`)",
        category: "dispatch",
        rationale: rust::DYN_PARAM,
    },
    VecBoxDyn => {
        code: "vec-box-dyn",
        description: "`Vec<Box<dyn T>>` prevents cache locality and inlining",
        category: "dispatch",
        rationale: rust::VEC_BOX_DYN,
    },
    DynField => {
        code: "dyn-field",
        description: "Dynamic dispatch in struct field (`Box<dyn T>`, `Arc<dyn T>`)",
        category: "dispatch",
        rationale: rust::DYN_FIELD,
    },
    CloneInLoop => {
        code: "clone-in-loop",
        description: "clone() called inside loop body (Arc/Rc suppressed when type is visible)",
        category: "performance",
        rationale: rust::CLONE_IN_LOOP,
    },
    DefaultHasher => {
        code: "default-hasher",
        description: "HashMap/HashSet with default SipHash hasher",
        category: "performance",
        rationale: rust::DEFAULT_HASHER,
    },
    MixedConcerns => {
        code: "mixed-concerns",
        description: "Disconnected type groups indicate mixed concerns",
        category: "structure",
        rationale: shared::MIXED_CONCERNS,
    },
    InlineTests => {
        code: "inline-tests",
        description: "Test module embedded in source file",
        category: "structure",
        rationale: rust::INLINE_TESTS,
    },
    GenericNaming => {
        code: "generic-naming",
        description: "High ratio of generic variable names in a function",
        category: "naming",
        rationale: rust::GENERIC_NAMING,
    },
    LetUnderscoreResult => {
        code: "let-underscore-result",
        description: "let _ = discards a potentially fallible Result",
        category: "structure",
        rationale: rust::LET_UNDERSCORE_RESULT,
    },
    HighParamCount => {
        code: "high-param-count",
        description: "Function has too many parameters",
        category: "structure",
        rationale: shared::HIGH_PARAM_COUNT,
    },
    LongFunctionBody => {
        code: "long-function-body",
        description: "Function body exceeds the configured line ceiling",
        category: "structure",
        rationale: shared::LONG_FUNCTION_BODY,
    },
    ModuleRootDefinitions => {
        code: "module-root-definitions",
        description: "Item defined in a module-root file (mod.rs/lib.rs)",
        category: "structure",
        rationale: rust::MODULE_ROOT_DEFINITIONS,
    },
    ItemVisibilityPolicy { detail: VisibilityDetail } => {
        code: "item-visibility-policy",
        description: "Configured item does not match its required visibility",
        category: "structure",
        rationale: rust::ITEM_VISIBILITY_POLICY,
    },
    FeatureBoundary => {
        code: "feature-boundary",
        description: "Cargo feature crosses a configured boundary",
        category: "structure",
        rationale: rust::FEATURE_BOUNDARY,
    },
    FlatModuleFamily => {
        code: "flat-module-family",
        description: "Prefixed module family member outside its package directory",
        category: "structure",
        rationale: rust::FLAT_MODULE_FAMILY,
    },
    ConflictingModuleRoot => {
        code: "conflicting-module-root",
        description: "Sibling `<stem>.rs` and `<stem>/` module roots",
        category: "structure",
        rationale: rust::CONFLICTING_MODULE_ROOT,
    },
    UngatedTestApi => {
        code: "ungated-test-api",
        description: "Test-only API under src/ not gated behind a feature",
        category: "structure",
        rationale: rust::UNGATED_TEST_API,
    },
    HighMethodCount { type_name: Box<str> } => {
        code: "high-method-count",
        description: "Type has too many inherent methods (god-object)",
        category: "structure",
        rationale: shared::HIGH_METHOD_COUNT,
    },
    ScatteredInherentImpl => {
        code: "scattered-inherent-impl",
        description: "A type's inherent impls span more than one file",
        category: "structure",
        rationale: rust::SCATTERED_INHERENT_IMPL,
    },
    LargeSourceFile => {
        code: "large-source-file",
        description: "Source file exceeds the configured line ceiling",
        category: "structure",
        rationale: shared::LARGE_SOURCE_FILE,
    },
    ExplicitAny => {
        code: "explicit-any",
        description: "TypeScript `any` type",
        category: "script",
        rationale: script::EXPLICIT_ANY,
    },
    DoubleAssertion => {
        code: "double-assertion",
        description: "Type assertion through another assertion",
        category: "script",
        rationale: script::DOUBLE_ASSERTION,
    },
    NonNullAssertion => {
        code: "non-null-assertion",
        description: "TypeScript non-null assertion `!`",
        category: "script",
        rationale: script::NON_NULL_ASSERTION,
    },
    TsSuppression => {
        code: "ts-suppression",
        description: "`@ts-ignore` or `@ts-nocheck` comment",
        category: "script",
        rationale: script::TS_SUPPRESSION,
    },
    EmptyCatch => {
        code: "empty-catch",
        description: "`catch` block with no statement",
        category: "script",
        rationale: script::EMPTY_CATCH,
    },
    DroppedErrorCause => {
        code: "dropped-error-cause",
        description: "Error thrown in `catch` without the caught error",
        category: "script",
        rationale: script::DROPPED_ERROR_CAUSE,
    },
    AsyncForEach => {
        code: "async-foreach",
        description: "Async callback passed to `forEach`",
        category: "script",
        rationale: script::ASYNC_FOR_EACH,
    },
    AsyncPromiseExecutor => {
        code: "async-promise-executor",
        description: "Async function passed to `new Promise`",
        category: "script",
        rationale: script::ASYNC_PROMISE_EXECUTOR,
    },
    JsonClone => {
        code: "json-clone",
        description: "`JSON.parse(JSON.stringify(…))` deep copy",
        category: "script",
        rationale: script::JSON_CLONE,
    },
    NestedTernary => {
        code: "nested-ternary",
        description: "Ternary expression inside a ternary",
        category: "script",
        rationale: script::NESTED_TERNARY,
    },
    ConsoleLog => {
        code: "console-log",
        description: "`console` debugging output left in source",
        category: "script",
        rationale: script::CONSOLE_LOG,
    },
    EffectAsDerived => {
        code: "effect-as-derived",
        description: "`$effect` that only assigns one value",
        category: "svelte",
        rationale: svelte::EFFECT_AS_DERIVED,
    },
    StateNeverWritten => {
        code: "state-never-written",
        description: "Primitive `$state` that nothing writes",
        category: "svelte",
        rationale: svelte::STATE_NEVER_WRITTEN,
    },
    UnbindablePropWrite => {
        code: "unbindable-prop-write",
        description: "Write to a prop not marked `$bindable()`",
        category: "svelte",
        rationale: svelte::UNBINDABLE_PROP_WRITE,
    },
    StoreInComponent => {
        code: "store-in-component",
        description: "`svelte/store` import in a component",
        category: "svelte",
        rationale: svelte::STORE_IN_COMPONENT,
    },
    SvelteLegacySyntax => {
        code: "svelte-legacy-syntax",
        description: "Svelte 4 syntax that runes replace",
        category: "svelte",
        rationale: svelte::SVELTE_LEGACY_SYNTAX,
    },
    RawHtml => {
        code: "raw-html",
        description: "`{@html}` of a value that is not a literal",
        category: "svelte",
        rationale: svelte::RAW_HTML,
    },
    NotNullAssertion => {
        code: "not-null-assertion",
        description: "The Kotlin not-null assertion `!!`",
        category: "kotlin",
        rationale: kotlin::NOT_NULL_ASSERTION,
    },
    SwallowedException => {
        code: "swallowed-exception",
        description: "`catch` or `except` that drops what it caught",
        category: "exceptions",
        rationale: exceptions::SWALLOWED_EXCEPTION,
    },
    DroppedExceptionCause => {
        code: "dropped-exception-cause",
        description: "Exception raised in a handler without the caught one as its cause",
        category: "exceptions",
        rationale: exceptions::DROPPED_EXCEPTION_CAUSE,
    },
    GenericCatch => {
        code: "generic-catch",
        description: "Handler of every exception that never rethrows",
        category: "exceptions",
        rationale: exceptions::GENERIC_CATCH,
    },
    SwallowedCancellation => {
        code: "swallowed-cancellation",
        description: "Coroutine cancellation caught and not rethrown",
        category: "kotlin",
        rationale: kotlin::SWALLOWED_CANCELLATION,
    },
    UnstructuredCoroutine => {
        code: "unstructured-coroutine",
        description: "Coroutine launched in a scope nothing owns",
        category: "kotlin",
        rationale: kotlin::UNSTRUCTURED_COROUTINE,
    },
    RunBlocking => {
        code: "run-blocking",
        description: "`runBlocking` outside `main` and tests",
        category: "kotlin",
        rationale: kotlin::RUN_BLOCKING,
    },
    HardcodedDispatcher => {
        code: "hardcoded-dispatcher",
        description: "Coroutine dispatcher named where it is used",
        category: "kotlin",
        rationale: kotlin::HARDCODED_DISPATCHER,
    },
    ExposedMutableState => {
        code: "exposed-mutable-state",
        description: "Mutable collection or state visible outside its file",
        category: "kotlin",
        rationale: kotlin::EXPOSED_MUTABLE_STATE,
    },
    MutableDataClass => {
        code: "mutable-data-class",
        description: "`var` in a data class constructor",
        category: "kotlin",
        rationale: kotlin::MUTABLE_DATA_CLASS,
    },
    LateinitUsage => {
        code: "lateinit-usage",
        description: "`lateinit` property that nothing injects",
        category: "kotlin",
        rationale: kotlin::LATEINIT_USAGE,
    },
    NestedScopeFunction => {
        code: "nested-scope-function",
        description: "Scope function inside a scope function's lambda",
        category: "kotlin",
        rationale: kotlin::NESTED_SCOPE_FUNCTION,
    },
    TupleReturn => {
        code: "tuple-return",
        description: "`Pair` or `Triple` declared by a visible function or property",
        category: "kotlin",
        rationale: kotlin::TUPLE_RETURN,
    },
    ExtensionDumpFile => {
        code: "extension-dump-file",
        description: "File that only holds extensions of one type",
        category: "kotlin",
        rationale: kotlin::EXTENSION_DUMP_FILE,
    },
    DiscardedError => {
        code: "discarded-error",
        description: "Go error value that nothing reads",
        category: "go",
        rationale: go::DISCARDED_ERROR,
    },
    UnstoppableGoroutine => {
        code: "unstoppable-goroutine",
        description: "Goroutine whose loop has no way out",
        category: "go",
        rationale: go::UNSTOPPABLE_GOROUTINE,
    },
    LibraryPanic => {
        code: "library-panic",
        description: "`panic` outside `package main`",
        category: "go",
        rationale: go::LIBRARY_PANIC,
    },
    StoredContext => {
        code: "stored-context",
        description: "Struct field that holds a `context.Context`",
        category: "go",
        rationale: go::STORED_CONTEXT,
    },
    BlockingInAsync => {
        code: "blocking-in-async",
        description: "Blocking call in an `async def`",
        category: "python",
        rationale: python::BLOCKING_IN_ASYNC,
    },
    MutableModuleState => {
        code: "mutable-module-state",
        description: "Module-level value that a function changes",
        category: "python",
        rationale: python::MUTABLE_MODULE_STATE,
    },
    HiddenFailure => {
        code: "hidden-failure",
        description: "`|| true` after a command",
        category: "bash",
        rationale: bash::HIDDEN_FAILURE,
    },
    UncheckedCd => {
        code: "unchecked-cd",
        description: "`cd` whose failure nothing tests",
        category: "bash",
        rationale: bash::UNCHECKED_CD,
    },
}
