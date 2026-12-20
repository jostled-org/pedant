//! The rationales of the checks that judge Python alone.
//!
//! Each has more than one good fix. The reader knows which one fits, so the
//! text names them all.

use crate::violation::CheckRationale;

pub(in crate::checks) const BLOCKING_IN_ASYNC: CheckRationale = CheckRationale {
    problem: "The call holds the event loop's one thread until it returns. Every other task of the program waits with it, timeouts included, and no error says so.",
    fix: "Use an async library for the same work, run the call with `asyncio.to_thread`, make the function a plain `def` that its caller runs in a thread, or move the work out of the coroutine.",
    exception: "A program whose loop runs this one task, kept in a path override that records why.",
    llm_specific: false,
};

pub(in crate::checks) const MUTABLE_MODULE_STATE: CheckRationale = CheckRationale {
    problem: "Every caller in the process shares the value, so a function's result depends on what ran before it. Tests change each other's results, and two threads can change it at once.",
    fix: "Pass the value in, give it to a class that owns it, use `functools.cache` for a cache or `contextvars` for a value that follows one request, or build a constant once at module level.",
    exception: "A registry that decorators fill at import, kept in a path override that records why. A container that only module-level code fills is not flagged.",
    llm_specific: false,
};
