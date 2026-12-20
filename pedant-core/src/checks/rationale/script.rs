//! The rationales of checks that judge JavaScript, TypeScript, and the scripts
//! and markup of a Svelte component.

use crate::violation::CheckRationale;

pub(in crate::checks) const EXPLICIT_ANY: CheckRationale = CheckRationale {
    problem: "`any` switches type checking off for every value it touches, and it spreads: whatever reads an `any` gets `any` back. A codebase gains it one escape hatch at a time, usually where a type was hard to write.",
    fix: "Use `unknown` and narrow it with a check, or write the type. For a third-party gap, declare the shape you rely on.",
    exception: "A boundary that receives truly untyped data and validates it on the next line, with a path override recording why.",
    llm_specific: false,
};

pub(in crate::checks) const DOUBLE_ASSERTION: CheckRationale = CheckRationale {
    problem: "`x as unknown as T` tells the compiler to accept a type it has already proven wrong. It is the strongest way TypeScript offers to lie, and it hides the bug the compiler found.",
    fix: "Fix the types so a single assertion, or none, suffices. For data from outside, check its shape at runtime and let the check narrow it.",
    exception: "Test doubles that stand in for a large interface, kept in a test path override.",
    llm_specific: false,
};

pub(in crate::checks) const NON_NULL_ASSERTION: CheckRationale = CheckRationale {
    problem: "`x!` claims a value is present without checking. When the claim is wrong the failure surfaces later and elsewhere, as an `undefined` the type said could not happen.",
    fix: "Narrow with a check and handle the absent case, or use `??` with a real default. Change the type when the value can never be absent.",
    exception: "None that a check and an early return cannot express.",
    llm_specific: false,
};

pub(in crate::checks) const TS_SUPPRESSION: CheckRationale = CheckRationale {
    problem: "`@ts-ignore` silences every error on the next line, including ones that appear later, and `@ts-nocheck` silences a whole file. Neither says what it hides, and neither notices when the error goes away.",
    fix: "Fix the error. When it must stay, use `@ts-expect-error` with the reason: it fails once the error is gone.",
    exception: "Generated files, excluded with a path override.",
    llm_specific: false,
};

pub(in crate::checks) const EMPTY_CATCH: CheckRationale = CheckRationale {
    problem: "An empty `catch` swallows every error the `try` raises, including ones nobody anticipated. A comment inside explains the intent but still swallows the error.",
    fix: "Handle the error, rethrow it, or let it propagate. To ignore one known error, test for it and rethrow the rest.",
    exception: "Best-effort cleanup whose failure cannot matter, kept in a path override that records why.",
    llm_specific: false,
};

pub(in crate::checks) const DROPPED_ERROR_CAUSE: CheckRationale = CheckRationale {
    problem: "Throwing a new error from a `catch` without the caught one discards its stack and message. The report then names where the error was rethrown, not where it happened.",
    fix: "Pass the caught error as the cause: `throw new AppError('…', { cause: error })`.",
    exception: "None. A wrapper that wants a clean message can still carry the cause.",
    llm_specific: false,
};

pub(in crate::checks) const ASYNC_FOR_EACH: CheckRationale = CheckRationale {
    problem: "`forEach` ignores the promise each async callback returns. The loop finishes before the work does, nothing waits for it, and a rejection escapes every surrounding `try`.",
    fix: "Use `for…of` with `await` for sequential work, or `await Promise.all(items.map(async …))` for concurrent work.",
    exception: "None. A deliberately unawaited fan-out should say so with `void` on each promise.",
    llm_specific: false,
};

pub(in crate::checks) const ASYNC_PROMISE_EXECUTOR: CheckRationale = CheckRationale {
    problem: "The `Promise` constructor ignores the promise an async executor returns, so an error thrown after its first `await` never rejects the new promise. The caller waits forever or gets an unhandled rejection.",
    fix: "Drop the `new Promise` wrapper and make the enclosing function async, or keep the executor synchronous.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const JSON_CLONE: CheckRationale = CheckRationale {
    problem: "A JSON round trip loses `Date`, `Map`, `Set`, `undefined`, and class identity, and it throws on cycles and `BigInt`. It also serializes the whole value to a string first.",
    fix: "Use `structuredClone`, which keeps those types and handles cycles.",
    exception: "Code that must also strip what JSON cannot represent, with a comment that says so.",
    llm_specific: false,
};

pub(in crate::checks) const NESTED_TERNARY: CheckRationale = CheckRationale {
    problem: "Each nested conditional doubles the paths a reader must hold, and the operator precedence of a chain is easy to misread.",
    fix: "Use `if` statements with early returns, a `switch`, or a lookup object.",
    exception: "None.",
    llm_specific: false,
};

pub(in crate::checks) const CONSOLE_LOG: CheckRationale = CheckRationale {
    problem: "Debug output left in source writes noise to every user's console or log and may print data that was never meant to leave the process.",
    fix: "Remove it, or route it through the project's logger. `console.warn` and `console.error` are not flagged.",
    exception: "Command-line tools whose output is `console.log`, excluded with a path override.",
    llm_specific: false,
};
