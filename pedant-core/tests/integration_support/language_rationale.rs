//! The rationale of each check that one language or two have names every fix the
//! reader chooses between.

use pedant_core::ALL_CHECKS;
use pedant_core::checks::lookup_rationale;

/// A check's category and code, and the spelling or words its fix must hold for
/// each alternative.
const ALTERNATIVES: &[(&str, &str, &[&str])] = &[
    (
        "kotlin",
        "not-null-assertion",
        &[
            "?:",
            "?.let",
            "requireNotNull",
            "checkNotNull",
            "smart-cast",
            "non-null type",
        ],
    ),
    (
        "exceptions",
        "swallowed-exception",
        &[
            "Handle",
            "toIntOrNull",
            "getOrNull",
            "narrow",
            "rethrow",
            "test for",
            "contextlib.suppress",
            "propagate",
        ],
    ),
    (
        "exceptions",
        "dropped-exception-cause",
        &[
            "cause",
            "rethrow the original",
            "sealed",
            "from error",
            "from None",
            "add_note",
        ],
    ),
    (
        "exceptions",
        "generic-catch",
        &["narrow", "sealed", "propagate", "boundary"],
    ),
    (
        "kotlin",
        "swallowed-cancellation",
        &[
            "`CancellationException` clause first",
            "narrower",
            "ensureActive()",
            "out of suspend code",
            "one project helper",
        ],
    ),
    (
        "kotlin",
        "unstructured-coroutine",
        &[
            "`suspend`",
            "coroutineScope { }",
            "inject",
            "lifecycle scope",
        ],
    ),
    (
        "kotlin",
        "run-blocking",
        &["`suspend`", "launch", "owning scope", "callback"],
    ),
    (
        "kotlin",
        "hardcoded-dispatcher",
        &["inject", "default parameter", "boundary"],
    ),
    (
        "kotlin",
        "exposed-mutable-state",
        &[
            "private backing property",
            "asStateFlow()",
            "`List`",
            "private set",
            "copy",
        ],
    ),
    (
        "kotlin",
        "mutable-data-class",
        &["`val`", "copy()", "plain class", "identity", "builder"],
    ),
    (
        "kotlin",
        "lateinit-usage",
        &["constructor parameter", "by lazy", "nullable type", "order"],
    ),
    (
        "kotlin",
        "nested-scope-function",
        &["named local", "extract a function", "one scope function"],
    ),
    (
        "kotlin",
        "tuple-return",
        &["named data class", "split the function", "existing type"],
    ),
    (
        "kotlin",
        "extension-dump-file",
        &["receiver's file", "its one client", "members"],
    ),
    (
        "go",
        "discarded-error",
        &["%w", "handle it", "errors.Join", "log it", "boundary"],
    ),
    (
        "go",
        "unstoppable-goroutine",
        &[
            "ctx.Done()",
            "channel that its owner closes",
            "done channel",
            "in the caller",
        ],
    ),
    (
        "go",
        "library-panic",
        &[
            "Return an error",
            "`Must`",
            "where it enters",
            "type that cannot hold",
        ],
    ),
    (
        "go",
        "stored-context",
        &["first parameter", "CancelFunc", "one call"],
    ),
    (
        "python",
        "blocking-in-async",
        &[
            "async library",
            "asyncio.to_thread",
            "plain `def`",
            "out of the coroutine",
        ],
    ),
    (
        "python",
        "mutable-module-state",
        &[
            "Pass the value in",
            "class that owns it",
            "functools.cache",
            "contextvars",
            "constant once",
        ],
    ),
    (
        "bash",
        "hidden-failure",
        &[
            "one status",
            "test for the case first",
            "both outcomes",
            "log the failure",
            "let it fail",
        ],
    ),
    (
        "bash",
        "unchecked-cd",
        &[
            "|| exit",
            "|| return",
            "subshell",
            "git -C",
            "absolute paths",
        ],
    ),
];

/// The categories whose checks each have more than one fix.
const CATEGORIES: &[&str] = &["exceptions", "kotlin", "go", "python", "bash"];

pub(crate) fn language_rationales_name_their_alternatives() {
    for (category, code, alternatives) in ALTERNATIVES {
        let info = ALL_CHECKS
            .iter()
            .find(|info| info.code == *code)
            .unwrap_or_else(|| panic!("{code} is missing from the catalog"));
        assert_eq!(
            (info.category, info.llm_specific),
            (*category, false),
            "{code}"
        );
        let fix = lookup_rationale(code)
            .expect("a listed check has a rationale")
            .fix;
        for alternative in *alternatives {
            assert!(
                fix.to_lowercase().contains(&alternative.to_lowercase()),
                "{code} does not name {alternative}: {fix}"
            );
        }
    }
    let listed = ALL_CHECKS
        .iter()
        .filter(|info| CATEGORIES.contains(&info.category))
        .count();
    assert_eq!(listed, ALTERNATIVES.len());
}

/// What `pedant explain` prints for each Kotlin check: its problem, its fix, and
/// its exception. Stated here, never read back from the catalog.
const EXPLAINED: &[(&str, &str, &str, &str)] = &[
    (
        "not-null-assertion",
        "`!!` turns a null the type system tracks into a `NullPointerException` at runtime, with no word about which assumption failed.",
        "Use `?:` with a default or an early return, `?.let { }`, `requireNotNull` or `checkNotNull` with a message, or a local `val` that the compiler can smart-cast. If the value is never null, give it a non-null type where it is made.",
        "None.",
    ),
    (
        "swallowed-exception",
        "The failure disappears. The code after it runs as if the work succeeded, and nothing records why it did not. A comment in the block does not change that.",
        "Handle the error, narrow the caught type and rethrow the rest, test for the case first, or remove the handler and let the exception propagate. Kotlin: an API that does not throw (`toIntOrNull`, `getOrNull`). Python: `contextlib.suppress` with the narrow type, which says that the failure is expected.",
        "None.",
    ),
    (
        "dropped-exception-cause",
        "The new exception does not name the caught one as its cause. In Kotlin the log shows where the code gave up and not what went wrong, and a message copied from the caught exception keeps no stack trace. In Python the traceback shows both, but says that the second happened while the first was handled, and `__cause__` is empty.",
        "State the cause, rethrow the original, or return an error type that carries it. Kotlin: pass the caught exception as the `cause`, or return a sealed error type. Python: `raise ... from error`, `from None` to hide it on purpose, or `add_note` and a bare `raise`.",
        "An exception that crosses a trust boundary and must not reveal what failed, after the original is logged. In Python, `from None` states that.",
    ),
    (
        "generic-catch",
        "A handler for every exception covers programming errors too, so a null dereference, a misspelled name, or a bad index is handled as if it were the failure the code expected. Kotlin: `Exception`, `Throwable`, and `RuntimeException`. Python: a bare `except`, `Exception`, and `BaseException`.",
        "Narrow the type to what the call can throw, return a result that names each failure (in Kotlin, a sealed type), or let the exception propagate to a boundary that owns the policy.",
        "That boundary itself, such as a request handler or a worker loop, kept in a path override that records why.",
    ),
    (
        "swallowed-cancellation",
        "A cancelled coroutine stops by throwing `CancellationException`. Code that catches it and goes on keeps a cancelled coroutine running, and its scope waits for it. `runCatching` catches it too.",
        "Put a rethrowing `CancellationException` clause first, catch a narrower type, call `ensureActive()` in the clause, or move the `try` out of suspend code. A project that needs this often can keep one project helper that rethrows.",
        "None.",
    ),
    (
        "unstructured-coroutine",
        "The scope belongs to no object, so the coroutine is not a child of the work that started it. It can outlive the screen, request, or test around it, and a failure in it does not reach them.",
        "Make the function `suspend` and use `coroutineScope { }`, inject the scope of the object that owns the work, or use a lifecycle scope such as `viewModelScope`.",
        "Work that must live as long as the process, kept in a path override that records why.",
    ),
    (
        "run-blocking",
        "`runBlocking` holds its thread until the coroutine ends. On a main thread the program freezes. On a small thread pool it can deadlock, because the coroutine may need the thread it holds.",
        "Make the caller `suspend`, launch the work in the owning scope, or restructure the callback so that it starts the work and returns.",
        "A callback that a library calls and that must return a result, kept in a path override that records why. `main`, the top level of a script, and test source sets are not flagged.",
    ),
    (
        "hardcoded-dispatcher",
        "A test cannot replace `IO`, `Default`, or `Unconfined` where the code names them, so the code runs on real threads and in real time. `Main` can be replaced only for the whole process, with `Dispatchers.setMain`. The choice of threads also spreads through code that should not know about it.",
        "Inject the dispatcher, make it a default parameter, or switch threads only at the boundary that owns the blocking call.",
        "The boundary that owns a blocking call, kept in a path override that records why. A parameter's default value and a declaration annotated `@Provides` are not flagged.",
    ),
    (
        "exposed-mutable-state",
        "Any caller can change the value without its owner knowing, so the owner can hold no invariant about it, and a change is hard to trace to its source.",
        "Keep a private backing property and expose a read-only view of it (`asStateFlow()`, `List`), expose a read-only type with `private set`, or declare a read-only type and return a copy.",
        "None.",
    ),
    (
        "mutable-data-class",
        "`equals` and `hashCode` read every constructor property. An instance that changes after it enters a `HashSet` or becomes a map key can no longer be found there.",
        "Use `val` and `copy()`, use a plain class whose equality is its identity, or build the value with a separate mutable builder.",
        "A framework that writes the property through its setter, kept in a path override that records why. A `var` in the class body is not flagged, because `equals` does not read it.",
    ),
    (
        "lateinit-usage",
        "The type says the value is there, and a read before the assignment throws `UninitializedPropertyAccessException`. The compiler cannot check the order.",
        "Take the value as a constructor parameter, use `by lazy`, declare a nullable type and handle the null, or change the order of initialization so that the value exists first.",
        "None. A local variable, an annotated property, which a framework assigns, and a test source set are not flagged.",
    ),
    (
        "nested-scope-function",
        "Each scope function gives `this` or `it` a new meaning. Inside two of them, a reader has to work out which receiver a name belongs to, and a member added to the inner one can change that without a compile error.",
        "Store the intermediate value in a named local, extract a function, or do the work in one scope function.",
        "None.",
    ),
    (
        "tuple-return",
        "`Pair` and `Triple` say how many values there are and not what they mean. Every caller reads `first` and `second`, and two values of one type can be swapped without a compile error.",
        "Return a named data class, split the function so that each one returns one value, or return an existing type that already holds both.",
        "None. Private and local declarations, and those in a script, are not flagged.",
    ),
    (
        "extension-dump-file",
        "The file groups code by the type it extends and not by what it is for. It grows with every client, and a reader of one client has to search it.",
        "Move each extension into the receiver's file or beside its one client, or make them members of the type.",
        "Extensions of a type from another library that many clients use, kept in a path override that records why.",
    ),
];

pub(crate) fn each_kotlin_rationale_is_exact() {
    for (code, problem, fix, exception) in EXPLAINED {
        let found = lookup_rationale(code).unwrap_or_else(|| panic!("no check `{code}`"));
        assert_eq!(
            (found.problem, found.fix, found.exception),
            (*problem, *fix, *exception),
            "{code}"
        );
    }
}
