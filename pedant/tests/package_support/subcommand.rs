//! One `pedant` subcommand run from the package directory, which is where
//! the tracked `tests/fixtures/` paths these roots pass resolve.

use crate::pedant_run::run_pedant_in;
use crate::process_guard::Completed;

/// Run `pedant <command> <args>` in the package directory under the guard.
pub(crate) fn run_subcommand(command: &str, args: &[&str], stdin: Option<&str>) -> Completed {
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push(command);
    full_args.extend_from_slice(args);
    run_pedant_in(env!("CARGO_MANIFEST_DIR"), &full_args, stdin)
}
