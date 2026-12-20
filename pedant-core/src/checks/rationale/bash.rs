//! The rationales of the checks that judge Bash alone.
//!
//! Each has more than one good fix. The reader knows which one fits, so the
//! text names them all.

use crate::violation::CheckRationale;

pub(in crate::checks) const HIDDEN_FAILURE: CheckRationale = CheckRationale {
    problem: "`|| true` accepts every status the command can give, so a missing program, a typing error, and a full disk look like the one failure the author expected.",
    fix: "Accept the one status that is expected and fail on the rest, test for the case first, use an `if` that states both outcomes, log the failure, or let it fail.",
    exception: "None. `kill`, `wait`, `let`, `((...))`, and `read -d ''` are not flagged, because they give a failure status when nothing went wrong.",
    llm_specific: false,
};

pub(in crate::checks) const UNCHECKED_CD: CheckRationale = CheckRationale {
    problem: "When the directory is missing, the script stays where it was and every later command runs there. An `rm` or a `git` command then changes the wrong tree.",
    fix: "Leave with `|| exit` or `|| return`, run the work in a subshell as `(cd dir && work)`, use the command's own directory option such as `git -C`, or give absolute paths.",
    exception: "None. A script that sets `errexit` is not flagged.",
    llm_specific: false,
};
