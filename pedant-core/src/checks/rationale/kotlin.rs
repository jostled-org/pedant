//! The rationales of checks that judge Kotlin alone.
//!
//! Each has more than one good fix. The reader knows which one fits, so the
//! text names them all.

use crate::violation::CheckRationale;

pub(in crate::checks) const NOT_NULL_ASSERTION: CheckRationale = CheckRationale {
    problem: "`!!` turns a null the type system tracks into a `NullPointerException` at runtime, with no word about which assumption failed.",
    fix: "Use `?:` with a default or an early return, `?.let { }`, `requireNotNull` or `checkNotNull` with a message, or a local `val` that the compiler can smart-cast. If the value is never null, give it a non-null type where it is made.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const SWALLOWED_EXCEPTION: CheckRationale = CheckRationale {
    problem: "The failure disappears. The code after it runs as if the work succeeded, and nothing records why it did not. A comment in the block does not change that.",
    fix: "Handle the error, call an API that does not throw (`toIntOrNull`, `getOrNull`), narrow the caught type and rethrow the rest, or remove the `catch` and let the exception propagate.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const DROPPED_EXCEPTION_CAUSE: CheckRationale = CheckRationale {
    problem: "The new exception replaces the caught one, so the log shows where the code gave up and not what went wrong. A message copied from the caught exception keeps no stack trace.",
    fix: "Pass the caught exception as the `cause`, rethrow the original, or return a sealed error type that carries it.",
    exception: "An exception that crosses a trust boundary and must not reveal what failed, after the original is logged.",
    llm_specific: false,
};

pub(in crate::checks) const GENERIC_CATCH: CheckRationale = CheckRationale {
    problem: "`Exception`, `Throwable`, and `RuntimeException` cover programming errors too, so a null dereference or a bad index is handled as if it were the failure the code expected.",
    fix: "Narrow the type to what the call can throw, return a sealed result that names each failure, or let the exception propagate to a boundary that owns the policy.",
    exception: "That boundary itself, such as a request handler or a worker loop, kept in a path override that records why.",
    llm_specific: false,
};

pub(in crate::checks) const SWALLOWED_CANCELLATION: CheckRationale = CheckRationale {
    problem: "A cancelled coroutine stops by throwing `CancellationException`. Code that catches it and goes on keeps a cancelled coroutine running, and its scope waits for it. `runCatching` catches it too.",
    fix: "Put a rethrowing `CancellationException` clause first, catch a narrower type, call `ensureActive()` in the clause, or move the `try` out of suspend code. A project that needs this often can keep one project helper that rethrows.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const UNSTRUCTURED_COROUTINE: CheckRationale = CheckRationale {
    problem: "The scope belongs to no object, so the coroutine is not a child of the work that started it. It can outlive the screen, request, or test around it, and a failure in it does not reach them.",
    fix: "Make the function `suspend` and use `coroutineScope { }`, inject the scope of the object that owns the work, or use a lifecycle scope such as `viewModelScope`.",
    exception: "Work that must live as long as the process, kept in a path override that records why.",
    llm_specific: false,
};

pub(in crate::checks) const RUN_BLOCKING: CheckRationale = CheckRationale {
    problem: "`runBlocking` holds its thread until the coroutine ends. On a main thread the program freezes. On a small thread pool it can deadlock, because the coroutine may need the thread it holds.",
    fix: "Make the caller `suspend`, launch the work in the owning scope, or restructure the callback so that it starts the work and returns.",
    exception: "A callback that a library calls and that must return a result, kept in a path override that records why. `main`, the top level of a script, and test source sets are not flagged.",
    llm_specific: false,
};

pub(in crate::checks) const HARDCODED_DISPATCHER: CheckRationale = CheckRationale {
    problem: "A test cannot replace `IO`, `Default`, or `Unconfined` where the code names them, so the code runs on real threads and in real time. `Main` can be replaced only for the whole process, with `Dispatchers.setMain`. The choice of threads also spreads through code that should not know about it.",
    fix: "Inject the dispatcher, make it a default parameter, or switch threads only at the boundary that owns the blocking call.",
    exception: "The boundary that owns a blocking call, kept in a path override that records why. A parameter's default value and a declaration annotated `@Provides` are not flagged.",
    llm_specific: false,
};

pub(in crate::checks) const EXPOSED_MUTABLE_STATE: CheckRationale = CheckRationale {
    problem: "Any caller can change the value without its owner knowing, so the owner can hold no invariant about it, and a change is hard to trace to its source.",
    fix: "Keep a private backing property and expose a read-only view of it (`asStateFlow()`, `List`), expose a read-only type with `private set`, or declare a read-only type and return a copy.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const MUTABLE_DATA_CLASS: CheckRationale = CheckRationale {
    problem: "`equals` and `hashCode` read every constructor property. An instance that changes after it enters a `HashSet` or becomes a map key can no longer be found there.",
    fix: "Use `val` and `copy()`, use a plain class whose equality is its identity, or build the value with a separate mutable builder.",
    exception: "A framework that writes the property through its setter, kept in a path override that records why. A `var` in the class body is not flagged, because `equals` does not read it.",
    llm_specific: false,
};

pub(in crate::checks) const LATEINIT_USAGE: CheckRationale = CheckRationale {
    problem: "The type says the value is there, and a read before the assignment throws `UninitializedPropertyAccessException`. The compiler cannot check the order.",
    fix: "Take the value as a constructor parameter, use `by lazy`, declare a nullable type and handle the null, or change the order of initialization so that the value exists first.",
    exception: "None. A local variable, an annotated property, which a framework assigns, and a test source set are not flagged.",
    llm_specific: false,
};

pub(in crate::checks) const NESTED_SCOPE_FUNCTION: CheckRationale = CheckRationale {
    problem: "Each scope function gives `this` or `it` a new meaning. Inside two of them, a reader has to work out which receiver a name belongs to, and a member added to the inner one can change that without a compile error.",
    fix: "Store the intermediate value in a named local, extract a function, or do the work in one scope function.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const TUPLE_RETURN: CheckRationale = CheckRationale {
    problem: "`Pair` and `Triple` say how many values there are and not what they mean. Every caller reads `first` and `second`, and two values of one type can be swapped without a compile error.",
    fix: "Return a named data class, split the function so that each one returns one value, or return an existing type that already holds both.",
    exception: "None. Private and local declarations, and those in a script, are not flagged.",
    llm_specific: false,
};

pub(in crate::checks) const EXTENSION_DUMP_FILE: CheckRationale = CheckRationale {
    problem: "The file groups code by the type it extends and not by what it is for. It grows with every client, and a reader of one client has to search it.",
    fix: "Move each extension into the receiver's file or beside its one client, or make them members of the type.",
    exception: "Extensions of a type from another library that many clients use, kept in a path override that records why.",
    llm_specific: false,
};
