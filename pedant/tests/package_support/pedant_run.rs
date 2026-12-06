//! The one ordinary `pedant` run of this package's tests: a working directory,
//! arguments, and optional stdin, under the shared process guard.
//!
//! Every root that has no fixture-specific environment to state reaches the
//! binary here, so each such child is owned, bounded, and reaped by
//! `process_guard.rs`. A run returns only after teardown, and only once it has
//! finished inside its ceiling and left nothing running.

use std::path::Path;
use std::time::Duration;

use crate::process_guard::{BUDGET, Completed, REAP_BUDGET, Run, execute};

/// A `--semantic` run loads rust-analyzer over a whole workspace. The widest
/// such run here analyzes this repository itself, which takes about three
/// minutes on an idle host, and a host busy with sibling suites can double
/// that.
const SEMANTIC_BUDGET: Duration = Duration::from_secs(600);

/// Run `pedant` with `args` in `cwd`, writing `stdin` to it when stated.
///
/// Panics, after teardown, when the guard cannot run the child, when the
/// child overruns its ceiling or dies by a signal, or when any member of its
/// tree outlives the guard.
pub(crate) fn run_pedant_in(
    cwd: impl AsRef<Path>,
    args: &[&str],
    stdin: Option<&str>,
) -> Completed {
    let mut run = Run::new(cwd.as_ref(), args);
    run.stdin = stdin.map(str::as_bytes);
    run.budget = budget_for(args);
    let completed = execute(&run)
        .unwrap_or_else(|failure| panic!("pedant {args:?} did not run under its guard: {failure}"));
    assert!(
        !completed.timed_out(),
        "pedant {args:?} overran its {:?} ceiling: {}",
        completed.budget,
        completed.transcript()
    );
    assert!(
        completed.code().is_some(),
        "pedant {args:?} ended without an exit code: {}",
        completed.transcript()
    );
    assert!(
        completed.tree_is_gone(REAP_BUDGET),
        "pedant {args:?} left tree {} running: {}",
        completed.tree_root(),
        completed.transcript()
    );
    completed
}

/// The ceiling a run's own arguments call for.
fn budget_for(args: &[&str]) -> Duration {
    match args.contains(&"--semantic") {
        true => SEMANTIC_BUDGET,
        false => BUDGET,
    }
}
