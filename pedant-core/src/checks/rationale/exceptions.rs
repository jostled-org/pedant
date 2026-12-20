//! The rationales of the checks that judge what a `catch` or an `except` does
//! with what it caught, in Kotlin and in Python.

use crate::violation::CheckRationale;

pub(in crate::checks) const SWALLOWED_EXCEPTION: CheckRationale = CheckRationale {
    problem: "The failure disappears. The code after it runs as if the work succeeded, and nothing records why it did not. A comment in the block does not change that.",
    fix: "Handle the error, narrow the caught type and rethrow the rest, test for the case first, or remove the handler and let the exception propagate. Kotlin: an API that does not throw (`toIntOrNull`, `getOrNull`). Python: `contextlib.suppress` with the narrow type, which says that the failure is expected.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const DROPPED_EXCEPTION_CAUSE: CheckRationale = CheckRationale {
    problem: "The new exception does not name the caught one as its cause. In Kotlin the log shows where the code gave up and not what went wrong, and a message copied from the caught exception keeps no stack trace. In Python the traceback shows both, but says that the second happened while the first was handled, and `__cause__` is empty.",
    fix: "State the cause, rethrow the original, or return an error type that carries it. Kotlin: pass the caught exception as the `cause`, or return a sealed error type. Python: `raise ... from error`, `from None` to hide it on purpose, or `add_note` and a bare `raise`.",
    exception: "An exception that crosses a trust boundary and must not reveal what failed, after the original is logged. In Python, `from None` states that.",
    llm_specific: false,
};

pub(in crate::checks) const GENERIC_CATCH: CheckRationale = CheckRationale {
    problem: "A handler for every exception covers programming errors too, so a null dereference, a misspelled name, or a bad index is handled as if it were the failure the code expected. Kotlin: `Exception`, `Throwable`, and `RuntimeException`. Python: a bare `except`, `Exception`, and `BaseException`.",
    fix: "Narrow the type to what the call can throw, return a result that names each failure (in Kotlin, a sealed type), or let the exception propagate to a boundary that owns the policy.",
    exception: "That boundary itself, such as a request handler or a worker loop, kept in a path override that records why.",
    llm_specific: false,
};
