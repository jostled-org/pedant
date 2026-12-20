//! The rationales of checks that judge more than one language.
//!
//! Every text holds in each language that reports the code. A `fix` names what
//! each language offers where they differ.

use crate::violation::CheckRationale;

pub(in crate::checks) const MAX_DEPTH: CheckRationale = CheckRationale {
    problem: "Deeply nested code is hard to read, test, and modify. Each nesting level adds cognitive load. Bugs hide in deep branches.",
    fix: "Extract functions, use early returns, flatten with guard clauses.",
    exception: "Complex parsers or state machines may need deeper nesting locally.",
    llm_specific: false,
};

pub(in crate::checks) const NESTED_CONDITIONAL: CheckRationale = CheckRationale {
    problem: "Conditional-in-conditional creates combinatorial complexity. Two independent conditions make up to four paths, three make eight, and it is hard to see which ones a test covers.",
    fix: "Decide once over the combined conditions, or extract a function. Rust: a tuple `match (a, b) { ... }`, or a match guard `Some(x) if x > 0 => ...`. Kotlin: one subject-less `when`, or a guard condition `is X if x.ok -> ...`. TypeScript and Go: early returns, or one condition with `&&`. Python: a `match` on a tuple, or a guard `case X if ...`. Bash: one `[[ ... && ... ]]`, or an early `return`.",
    exception: "None. Refactoring is always possible.",
    llm_specific: false,
};

pub(in crate::checks) const ELSE_CHAIN: CheckRationale = CheckRationale {
    problem: "A long `else if` chain is a match written as separate tests. It is easy to miss a case, and nothing checks that the chain covers them all.",
    fix: "State every case in one construct. Rust: a `match` on the compared value or on a boolean tuple, so precedence is explicit and the compiler checks exhaustiveness. Kotlin: a `when` on the subject, or one subject-less `when`. TypeScript: early returns, a `switch`, or a lookup object. Go: a `switch`, with or without a subject. Python: a `match`, or a lookup `dict`. Bash: a `case`, or an early `return`.",
    exception: "None. One construct can state every case of a boolean chain.",
    llm_specific: false,
};

pub(in crate::checks) const FORBIDDEN_ELSE: CheckRationale = CheckRationale {
    problem: "`else` creates implicit branches. An explicit form names every branch. The compiler checks that a Rust `match` covers every case, and that a Kotlin `when` does when it is an expression or its subject is an enum, a sealed type, or a `Boolean`.",
    fix: "State each branch, or leave by an early return with a guard clause. Rust: `match`. Kotlin: `when`. TypeScript: an early return, or a lookup object. Go: an early return, or a `switch`. Python: an early return, or a `match`. Bash: an early `return`, or a `case`.",
    exception: "This is a style preference. Clippy (`match_bool`) and the Kotlin coding conventions both prefer `if` and `else` for one boolean condition. Disable with `forbid_else = false` if you disagree.",
    llm_specific: false,
};

pub(in crate::checks) const MIXED_CONCERNS: CheckRationale = CheckRationale {
    problem: "Disconnected type groups in a single file indicate mixed concerns. Types that share no fields, supertypes, trait bounds, or function signatures belong in separate files.",
    fix: "Split the file along connected components, one group of related types to a file. Rust: each file is a module of its own. Kotlin: the files can stay in one package.",
    exception: "Re-export modules or files that intentionally collect small, independent items (e.g., error enums).",
    llm_specific: true,
};

pub(in crate::checks) const HIGH_PARAM_COUNT: CheckRationale = CheckRationale {
    problem: "Functions with many parameters are hard to call correctly. Callers can swap two arguments of one type, and a new required parameter breaks every call site.",
    fix: "Group related parameters into one value, or split the function if they serve different concerns. Rust: a struct, with a builder for optional configuration. Kotlin: a data class. TypeScript: an options object. Go: a struct, or functional options. Python: a dataclass, or keyword-only parameters. Bash: named options that a `while` and `case` read.",
    exception: "A signature the code does not own: an FFI binding, or an implementation of a type from a library.",
    llm_specific: true,
};

pub(in crate::checks) const LONG_FUNCTION_BODY: CheckRationale = CheckRationale {
    problem: "A single oversized function body concentrates many responsibilities in one scope. It resists testing, hides bugs in the middle, and is a common failure mode in AI-generated code. Nesting and parameter checks measure body shape, not body extent.",
    fix: "Extract cohesive sections into named helper functions. Each function should do one job describable without the word `and`.",
    exception: "Generated code or exhaustive dispatchers (`match`, `when`, `switch`, `case`) where every arm is a trivial one-liner.",
    llm_specific: false,
};

pub(in crate::checks) const HIGH_METHOD_COUNT: CheckRationale = CheckRationale {
    problem: "A type whose own methods span many unrelated concerns is a god-object. No check of how types connect can see it, because it is one type. It is a common failure mode in large AI-generated code.",
    fix: "Extract cohesive groups of methods onto collaborator types the god-object delegates to. Pure forwarders that preserve the public API are not counted.",
    exception: "A facade that has genuinely shed its logic into collaborators and keeps only thin forwarders — those are excluded by default.",
    llm_specific: false,
};

pub(in crate::checks) const LARGE_SOURCE_FILE: CheckRationale = CheckRationale {
    problem: "A file that accumulates many unrelated items becomes a dumping ground: hard to navigate, review, and reason about, and a sign that distinct concerns were never split into modules. Per-function and per-type size checks miss it because each item can be small while the file as a whole is enormous.",
    fix: "Split the file into focused modules grouped by concern. Rust: submodules, re-exported from the module root with `pub use`. Kotlin: files of one package, each named for what it holds. TypeScript and Python: one module per concern, imported where it is used. Go: files of one package, each named for what it holds. Bash: a library for each concern, read with `source`.",
    exception: "Generated files, or a documented aggregation point with a per-path threshold override recording the rationale.",
    llm_specific: false,
};
