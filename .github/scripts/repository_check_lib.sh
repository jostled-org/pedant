#!/usr/bin/env bash
#
# Repository checks share cargo captures, dependency closure assertions and
# sentinel scans that verify capability detection before judging real sources.
# Run cargo through cargo_capture so infrastructure failures exit with 75.
#
# Callers may disable errexit. Guard the source here because later function
# definitions would hide a failed load. Clear CDPATH to keep the resolved
# directory local and use a distinct variable to preserve the caller's script_dir.
REPOSITORY_CHECK_LIB_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" \
    || REPOSITORY_CHECK_LIB_DIR=""
if [ -z "${REPOSITORY_CHECK_LIB_DIR}" ] \
    || [ ! -r "${REPOSITORY_CHECK_LIB_DIR}/cargo_infrastructure.sh" ]; then
    echo "error: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
    exit 75
fi
# shellcheck source-path=SCRIPTDIR
# shellcheck source=cargo_infrastructure.sh
. "${REPOSITORY_CHECK_LIB_DIR}/cargo_infrastructure.sh" || exit 75

# `require_tools`, `rg_status`, `rg_status_over`, and `cargo_capture` are
# `cargo_infrastructure.sh`'s and reach every caller of this file through the
# source above. They live there rather than here because the packaged-workspace
# proof and the two lifecycle runners source that file alone, and a probe with
# two owners is a probe two owners can disagree about.

# ---------------------------------------------------------------------------
# Violations shared by repository checks
# ---------------------------------------------------------------------------

# How many violations the running check has reported.
#
# A boundary check reports every drift it found rather than the first, because
# an operator fixing one row wants the other rows named in the same run. The
# counter is the aggregate that decision needs, and it lives here because three
# checks had already written the same two-line `violation` for it.
CHECK_VIOLATIONS=0

# Report one violation and remember it.
violation() {
    echo "error: $*" >&2
    CHECK_VIOLATIONS=$((CHECK_VIOLATIONS + 1))
}

# Fail with one summary line unless every row of this check was clean.
#
# The status is the caller's, because only the caller knows what its own
# refusal means. A boundary check's drift is 1; the code-intelligence admission
# gate's unmet prerequisite is 64, which sends its caller to the plan rather
# than to the repository. That gate had written the counter, the reporter, and
# this refusal out line for line to change one number.
assert_no_violations() {
    if [ "${CHECK_VIOLATIONS}" -ne 0 ]; then
        echo "error: $1" >&2
        exit "${2:-1}"
    fi
}

# How many non-empty lines one newline-separated document holds.
#
# Every row table, every source listing, and every derived member list asks this
# question, and three copies of it had answered differently: one read a ripgrep
# matcher failure as a count of zero, and `wc -l` has the other half of the
# problem, because a listing of no rows is still one empty line. A loop over
# non-empty lines has neither hazard.
count_nonempty_lines() {
    local line count=0
    while IFS= read -r line; do
        [ -n "${line}" ] || continue
        count=$((count + 1))
    done <<<"$1"
    printf '%s' "${count}"
}

# How many separator-delimited fields one row states.
#
# A reader that splits on the first separator truncates a row that holds one
# too many to its prefix, which makes a required claim weaker rather than
# louder — and a row table's needles are exactly where a separator is the
# natural thing to write. Counted so a malformed row is refused where it is
# read.
count_fields() {
    local rest="$1" separator="$2" fields=1
    while [ "${rest}" != "${rest#*"${separator}"}" ]; do
        rest="${rest#*"${separator}"}"
        fields=$((fields + 1))
    done
    printf '%s' "${fields}"
}

# Whether a captured listing holds a line equal to a needle.
#
# The comparison is whole-line, so `pedant` cannot answer a claim about
# `pedant-core`. Three checks had written this byte for byte.
contains_line() {
    local haystack="$1" needle="$2" line
    while IFS= read -r line; do
        if [ "${line}" = "${needle}" ]; then
            return 0
        fi
    done <<<"${haystack}"
    return 1
}

# Whether a captured text holds one fixed substring anywhere.
#
# `contains_line` above answers the whole-line question; this answers the
# substring one, which is what a claim about a sentence inside a paragraph needs.
# Written as a `case` rather than through an external matcher for the reason the
# rest of this file gives: a matcher that failed to run and a document that does
# not state the claim leave through statuses a caller can confuse.
holds_text() {
    case "$1" in
        *"$2"*) return 0 ;;
    esac
    return 1
}

# One document with every run of whitespace reduced to a single space.
#
# A claim read out of prose is a claim about a sentence, and a sentence is the
# same claim whether its author's editor wrapped it at seventy-eight columns or
# left it on one line. A comparison over raw bytes would go red the day somebody
# reflowed a paragraph, and — worse — would push the next author toward claims
# short enough to survive wrapping, which is how a documentation contract stops
# asking anything.
#
# Stated here because the documentation check and its row table both need it, and
# two copies of a reduction are two ways to disagree about what a document says.
#
# Word splitting is the reduction: `set -f` keeps a `*` in the text from being
# read as a glob, and `"$*"` rejoins the fields with the first character of
# `IFS`. Bash's own `${var%%…}` and `${var#…}` are quadratic in the subject, so a
# reduction written with them costs eighteen seconds on a three-hundred-kilobyte
# document; this costs a twentieth of a second.
#
# The caller's own globbing is restored rather than turned on. Every call today
# sits inside a command substitution, so an unconditional `set +f` reaches no
# caller — but this is a shared library, and the first caller that reduces a
# document with `noglob` set would have it silently taken away.
collapse_whitespace() {
    local IFS=$' \t\n' joined had_noglob=""
    case $- in
        *f*) had_noglob=1 ;;
    esac
    set -f
    # Word splitting is the point.
    # shellcheck disable=SC2086
    set -- $1
    joined="$*"
    [ -n "${had_noglob}" ] || set +f
    printf '%s' "${joined}"
}

# ---------------------------------------------------------------------------
# Classified cargo invocations whose output the caller reads
# ---------------------------------------------------------------------------

# Run one lint or documentation command that no other job reaches.
#
# Usage: check_command <prefix> <label> <command> [args ...]
#
# The prefix is the tag its caller's matrix prints, and it is the only thing the
# two configuration checks did not share: the rest of this function was
# byte-identical in both, down to the order of the two printfs. A failure is
# folded into the aggregate rather than left to `set -e`, so one run names every
# command that failed instead of the first.
check_command() {
    local prefix="$1" label="$2"
    shift 2
    local failed=""
    printf '%s %s: %s\n' "${prefix}" "${label}" "$*"
    cargo_capture "${label}" "$@" || failed=1
    printf '%s\n' "${CARGO_CAPTURE_OUTPUT}"
    [ -z "${failed}" ] || violation "${label} failed"
}

# Anchor the working directory at the repository root.
#
# Inside a function, `${BASH_SOURCE[0]}` names the file that defined the
# function — this one — not the caller. So the anchor is this file's own
# location, and a check launched from any directory reads the same workspace.
# Without it, `cargo metadata` and `cargo tree` resolve whatever workspace the
# caller stood in, and a closure check run from a sibling Rust repo reports
# "'pedant-syntax' is not a workspace member": a true statement about the wrong
# workspace. The `-d` guards in the capability check have the same problem, and
# read "the trees are gone" only once the working directory is known.
cd_repo_root() {
    local lib_dir
    # Guarded on its own: an empty `lib_dir` would make the target below `/../..`,
    # which resolves to `/` and enters it, and the check would then describe the
    # filesystem root as this workspace.
    # `CDPATH` is cleared inside the substitution: `dirname` yields a bare
    # relative path for a script sourced through a relative path, `cd` then
    # consults `CDPATH`, and a match there both enters the wrong directory and
    # prints it — leaving `lib_dir` a two-line value naming another tree.
    #
    # Emptiness alone cannot catch a `dirname` that failed: `cd -- ""` succeeds
    # and stays put, so `pwd` would answer with the caller's own directory and
    # `lib_dir` would be non-empty and wrong. This file's own presence beside
    # `lib_dir` is what says the resolution landed where this function was
    # defined.
    lib_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || lib_dir=""
    if [ -z "${lib_dir}" ] || [ ! -r "${lib_dir}/repository_check_lib.sh" ]; then
        echo "error: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
        exit 1
    fi
    if ! cd -- "${lib_dir}/../.."; then
        echo "error: cannot enter the repository root above ${lib_dir}" >&2
        exit 1
    fi
}

# The workspace's own package list as `cargo metadata` JSON, once loaded.
WORKSPACE_METADATA=""

# Load the workspace's own package list, or leave with cargo's own diagnosis.
#
# `--no-deps` is load-bearing, not a speed-up: it is what makes `.packages[]`
# mean "workspace member" instead of "every crate in the dependency graph".
# Every caller reads the list with that meaning — the closure check derives its
# forbid set from it, and without the flag it forbids all of crates.io. Stated
# once here, so a caller cannot read the list under the wrong meaning.
#
# The document is loaded once and kept, because one closure check reads it for
# every row and a member list cannot change between two rows of one run.
#
# Called in the caller's own shell, so an unavailable registry reaches
# `cargo_record`'s 75 exit rather than a command substitution that swallows it.
load_workspace_metadata() {
    [ -z "${WORKSPACE_METADATA}" ] || return 0
    cargo_capture workspace_metadata cargo metadata --format-version 1 --no-deps || {
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        echo "error: cannot read this workspace's package list" >&2
        exit 1
    }
    WORKSPACE_METADATA="${CARGO_CAPTURE_OUTPUT}"
}

# Print the workspace's own package list as `cargo metadata` JSON.
workspace_metadata() {
    load_workspace_metadata
    printf '%s\n' "${WORKSPACE_METADATA}"
}

# Print every workspace member except the ones named, one per line.
#
# A closure proof forbids what a package may not reach, and a hand-written
# forbid list is the wrong shape for that: it goes stale the day a member joins,
# and the new member's edge then reads as clean. Every closure row therefore
# states what it may reach and derives the rest here. This is the one deriver:
# `check_tree_closure` calls it for the forbid set and, with no exclusions at
# all, for the member list a `member:` specification is validated against, and
# `verify_step.sh` calls it the same way for the list a plan's `test_scope:`
# entries are validated against.
#
# The document is loaded before jq reads it, so a `cargo metadata` that failed
# propagates with cargo's own message rather than emptying the forbid set
# silently, and it reaches jq on a here-string for the reason `assert_jq` gives.
# A caller must still assert the result is non-empty: a member list that loaded
# and named only the excluded packages forbids nothing.
workspace_members_excluding() {
    local metadata
    metadata="$(workspace_metadata)" || return 1
    jq -r --args \
        '.packages[].name | select(IN($ARGS.positional[]) | not)' "$@" \
        <<<"${metadata}"
}

# Whether a captured JSON document satisfies a jq predicate.
#
# Arguments after the predicate go to jq verbatim up to a literal `--`. Each
# argument after that `--` is one line of the failure report. The pass-through
# is what lets a caller bind a shell value with `--argjson` instead of splicing
# it into the program text: a predicate built by interpolation is one the caller
# cannot quote, and the separator keeps a jq flag from reading as a report line.
#
# The document is captured before this runs, so a cargo failure has already
# propagated with cargo's own message. What remains is jq's own failure, and a
# broken matcher must not read as a satisfied check: `jq -e` answers a false or
# null result with 1 and an empty result with 4, and every other status means
# jq never evaluated the predicate. Only the first two are violations.
#
# The document reaches jq on a here-string rather than through a pipe. Under
# `pipefail` a pipeline reports the first failing stage, so a `printf` that died
# would land in `status` and be reported below as jq's own exit — the wrong
# diagnostic from the one function whose purpose is telling "predicate false"
# apart from "matcher broken". A here-string leaves `status` jq's alone.
#
# A false predicate returns 1 rather than exiting. `assert_jq` below is the
# `set -e` form used by checks that stop at the first failed predicate. A jq
# that never evaluated the predicate exits from either form, because "the
# check did not run" is not a result a caller may accept.
check_jq() {
    local document="$1" predicate="$2" status=0 line
    shift 2
    local jq_argv=(-e)
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --)
                shift
                break
                ;;
            *)
                jq_argv+=("$1")
                shift
                ;;
        esac
    done
    jq_argv+=("${predicate}")
    jq "${jq_argv[@]}" <<<"${document}" >/dev/null || status=$?
    case "${status}" in
        0)
            return 0
            ;;
        1 | 4) ;;
        *)
            echo "error: jq exited ${status} without evaluating the predicate." >&2
            echo "The check did not run; this is a tool failure, not drift." >&2
            exit 1
            ;;
    esac
    for line in "$@"; do
        echo "${line}" >&2
    done
    return 1
}

# Fail unless a captured JSON document satisfies a jq predicate.
assert_jq() {
    check_jq "$@" || exit 1
}

# shellcheck source-path=SCRIPTDIR
# shellcheck source=repository_closure_lib.sh
. "${REPOSITORY_CHECK_LIB_DIR}/repository_closure_lib.sh" || exit 75
# shellcheck source-path=SCRIPTDIR
# shellcheck source=repository_capability_lib.sh
. "${REPOSITORY_CHECK_LIB_DIR}/repository_capability_lib.sh" || exit 75
