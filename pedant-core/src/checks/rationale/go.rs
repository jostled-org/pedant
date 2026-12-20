//! The rationales of the checks that judge Go alone.
//!
//! Each has more than one good fix. The reader knows which one fits, so the
//! text names them all.

use crate::violation::CheckRationale;

pub(in crate::checks) const DISCARDED_ERROR: CheckRationale = CheckRationale {
    problem: "A failed call goes on as if it succeeded, and nothing records why. The values beside the error are then whatever the function returns on failure, which is often empty.",
    fix: "Return the error wrapped with `%w`, handle it here, join it into the error the function already returns with `errors.Join`, or log it at the boundary that owns the policy.",
    exception: "A `Close` in a deferred function literal, and a `_test.go` file, are not flagged.",
    llm_specific: false,
};

pub(in crate::checks) const UNSTOPPABLE_GOROUTINE: CheckRationale = CheckRationale {
    problem: "The loop never ends, so the goroutine lives as long as the process and holds everything it refers to. Each call that starts one leaks another, and a program that shuts down cannot wait for it.",
    fix: "Select on `ctx.Done()`, range over a channel that its owner closes, select on a done channel, or run the loop in the caller, who decides when it starts.",
    exception: "Work that must live as long as the process, kept in a path override that records why.",
    llm_specific: false,
};

pub(in crate::checks) const LIBRARY_PANIC: CheckRationale = CheckRationale {
    problem: "A panic in a package ends the program of whoever imports it, unless they know to recover. The signature says nothing of it, so the caller finds out in production.",
    fix: "Return an error, add a `Must` variant beside a function that returns one, check the value where it enters the package, or use a type that cannot hold the bad value.",
    exception: "A state that only a bug in this package can reach. `main` packages, functions named `Must`, `init`, a panic that passes on what `recover` gave, and `_test.go` files are not flagged.",
    llm_specific: false,
};

pub(in crate::checks) const STORED_CONTEXT: CheckRationale = CheckRationale {
    problem: "A context belongs to one call. A struct that stores one outlives that call, so its methods run under a deadline that has passed or a cancellation that is not theirs, and a caller cannot give them another.",
    fix: "Pass the context as the first parameter of each method that needs it, keep only a `context.CancelFunc` to stop work the type owns, or make the struct a request that lives for one call.",
    exception: "A type that must satisfy an interface which takes no context, kept in a path override that records why.",
    llm_specific: false,
};
