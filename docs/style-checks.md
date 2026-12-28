# Style checks

[Pedant](../README.md) checks source files against project conventions. The default configuration checks nesting. Enable other checks in [`.pedant.toml`](configuration.md). The three policy checks (`item-visibility-policy`, `flat-module-family`, and `feature-boundary`) need rules before they can report anything.

```bash
pedant check src
pedant check src crates
pedant check -d 2 src/lib.rs
pedant list-checks
pedant explain max-depth
```

Pass directories directly. Pedant walks them recursively and counts a file once even if several paths include it. Shell expansion of `**` varies between shells.

## Read a finding

```bash
printf '%s\n' 'fn main() { if ready() { if valid() { save(); } } }' | pedant check --stdin
```

```text
<stdin>:1:26: nested-if: if nested inside if, consider combining conditions

Found 1 violation(s)
```

The location points to the inner `if`. Here `if ready() && valid()` keeps the evaluation order and removes a nesting level. Run `pedant explain nested-if` for the rationale and exceptions.

A `deny` finding exits with code 1. Warnings alone exit with code 0. An analysis error exits with code 2. For example, a file can cross the warning threshold for `large-source-file` before it reaches the denial threshold.

## Check catalog

72 checks across 13 groups. Each entry uses the code accepted by `pedant explain`.

| Category | Checks |
|----------|--------|
| Nesting | `max-depth`, `nested-if`, `if-in-match`, `nested-match`, `match-in-if`, `else-chain` |
| Forbidden patterns | `forbidden-attribute`, `forbidden-type`, `forbidden-call`, `forbidden-macro`, `forbidden-else`, `forbidden-unsafe` |
| Performance & dispatch | `dyn-return`, `dyn-param`, `vec-box-dyn`, `dyn-field`, `clone-in-loop`, `default-hasher` |
| Structure (per file) | `mixed-concerns`, `inline-tests`, `let-underscore-result`, `high-param-count`, `long-function-body`, `module-root-definitions`, `large-source-file`, `high-method-count`, `item-visibility-policy`, `ungated-test-api` |
| Structure (whole project) | `conflicting-module-root`, `flat-module-family`, `feature-boundary`, `scattered-inherent-impl` |
| Naming | `generic-naming` |
| Script (JavaScript and TypeScript) | `explicit-any`, `double-assertion`, `non-null-assertion`, `ts-suppression`, `empty-catch`, `dropped-error-cause`, `async-foreach`, `async-promise-executor`, `json-clone`, `nested-ternary`, `console-log` |
| Svelte | `effect-as-derived`, `state-never-written`, `unbindable-prop-write`, `store-in-component`, `svelte-legacy-syntax`, `raw-html` |
| Exceptions (Kotlin and Python) | `swallowed-exception`, `dropped-exception-cause`, `generic-catch` |
| Kotlin | `not-null-assertion`, `swallowed-cancellation`, `unstructured-coroutine`, `run-blocking`, `hardcoded-dispatcher`, `exposed-mutable-state`, `mutable-data-class`, `lateinit-usage`, `nested-scope-function`, `tuple-return`, `extension-dump-file` |
| Go | `discarded-error`, `unstoppable-goroutine`, `library-panic`, `stored-context` |
| Python | `blocking-in-async`, `mutable-module-state` |
| Bash | `hidden-failure`, `unchecked-cd` |

## Rust projects

Run whole-project checks from the workspace root and pass the entire tree. The `feature-boundary` check runs `cargo metadata`.

With one file, `high-method-count` counts the methods in that file. With a crate, it combines inherent methods across files when a type has one unambiguous definition. Pedant groups conditional implementations by `#[cfg]` predicate. It counts unconditional methods plus the largest alternative. This avoids adding together mutually exclusive platform implementations.

## JavaScript and TypeScript

Pedant reads `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, and `.cts`. Nesting depth counts `if`, `switch`, loops, and `try`. The checks for nested conditions, `else` branches, parameter counts, body length, file size, and method counts use the same switches as Rust.

The script-specific checks are opt-in. They use syntax. Detecting floating promises requires a type checker.

## Svelte

In a `.svelte` component, Pedant checks each script and markup expression. The script's `lang` determines its language. Markup follows the instance script. Findings use positions in the original component. The file size check counts the entire component.

- `effect-as-derived` and `state-never-written` also apply to runes in `.svelte.js` and `.svelte.ts` modules.
- `unbindable-prop-write` checks component `$props()` declarations.
- `store-in-component`, `svelte-legacy-syntax`, and `raw-html` apply to instance scripts and markup. Module scripts can export mutable bindings or create shared stores.

## Kotlin

For `.kt` and `.kts` files, `when` follows the Rust `match` rules. Loops and `try` also increase depth. Kotlin shares the checks for forbidden `else`, parameter and method counts, body length, mixed concerns, and file size.

| Check | What to review | Possible fix |
| --- | --- | --- |
| `not-null-assertion` | `!!` | Use a default, an early return, a safe call, or a non-null type |
| `swallowed-exception` | Empty `catch` | Handle the error, narrow the catch, or let it propagate |
| `dropped-exception-cause` | A new exception loses the caught one | Pass the cause to the constructor or rethrow |
| `generic-catch` | A broad catch that does not throw | Catch a specific type or return a sealed result |
| `swallowed-cancellation` | A swallowed `CancellationException` or `runCatching` in suspend code | Rethrow cancellation first or call `ensureActive()` |
| `unstructured-coroutine` | `GlobalScope` or an unowned scope | Use `coroutineScope` or a scope the owner manages |
| `run-blocking` | `runBlocking` outside entry points and tests | Make the caller suspend or launch from an existing scope |
| `hardcoded-dispatcher` | A fixed dispatcher outside parameter defaults and providers | Inject it or switch at the owning boundary |
| `exposed-mutable-state` | A visible mutable collection or state type | Expose a read-only view or return a copy |
| `mutable-data-class` | A `var` in a data class constructor | Use `val` and `copy()` or a separate builder |
| `lateinit-usage` | Unannotated `lateinit` outside tests | Initialize in the constructor or use `by lazy` |
| `nested-scope-function` | Nested `let`, `run`, `with`, `apply`, or `also` | Use a named local or extract a function |
| `tuple-return` | A public `Pair` or `Triple` result | Name the fields in a data class |
| `extension-dump-file` | A file contains only extensions of one type | Move them beside the receiver or their callers |

## Go, Python, and Bash

Pedant recognizes `.go`, `.py`, `.sh`, `.bash`, and `.zsh` files. An extensionless script can name its interpreter on the shebang line. Pedant also reads `setup.py` as a manifest.

| Language | Constructs that add depth | Other counting rules |
| --- | --- | --- |
| Go | `if`, `for`, `switch`, `select` | An `if` that only returns an error is a guard for `nested-if`. Method counts cover one file. |
| Python | `if`, `for`, `while`, `match`, `try` | Exclude `self` and `cls` from parameter counts and docstrings from body length. Count distinct method names. |
| Bash | `if`, `for`, `while`, `until`, `select`, `case` | The highest positional parameter a function reads determines its parameter count. |

Function literals, lambdas, comprehensions, `with`, subshells, and brace groups add no level. All three languages support the checks for nested conditions, `else` branches, parameter counts, body length, and file size. Python also supports the `match` family.

### Go

Pedant skips style checks in files marked `// Code generated … DO NOT EDIT.`.

| Check | What to review | Possible fix |
| --- | --- | --- |
| `discarded-error` | An ignored error from a known fallible call | Handle it locally, return it with context, or join it to another error |
| `unstoppable-goroutine` | A goroutine loops without an exit | Select on cancellation or range over a channel that closes |
| `library-panic` | A panic outside `package main`, `Must…` functions, `init`, and re-panics | Return an error or validate the value earlier |
| `stored-context` | A struct stores `context.Context` | Pass it as the first parameter or store only the cancel function |

### Python

| Check | What to review | Possible fix |
| --- | --- | --- |
| `swallowed-exception` | An `except` body contains only `pass`, `...`, or a string | Narrow the exception or make suppression explicit |
| `generic-catch` | A bare or broad handler that does not raise | Catch a narrower type or re-raise |
| `dropped-exception-cause` | A new exception omits `from` | Use `from e`, suppress the context explicitly, or re-raise |
| `blocking-in-async` | Blocking calls such as `time.sleep` inside `async def` | Use an async API or `asyncio.to_thread` |
| `mutable-module-state` | A function mutates or rebinds module state | Pass the state in, give it an owner, or use a cache |

### Bash

| Check | What to review | Possible fix |
| --- | --- | --- |
| `hidden-failure` | `\|\| true` or `\|\| :` discards a meaningful failure | Check the expected status and propagate other errors |
| `unchecked-cd` | Unchecked `cd` or `pushd` without `errexit` | Use `\|\| return`, `\|\| exit`, or a command such as `git -C` |

The hidden failure check allows common idioms involving `kill`, `wait`, `let`, arithmetic, `read -d ''`, and `|| : > file`.

## Parse errors

Invalid Rust, JavaScript, TypeScript, Svelte, Kotlin, Go, or Python source can stop `check` with exit code 2. A Svelte parse error can occur in the component or an embedded script.

Some valid Bash constructs exceed the grammar. Pedant checks the statements it can read and reports `<path>: Bash not judged at lines L-M` on stderr. That diagnostic alone does not change the exit code.
