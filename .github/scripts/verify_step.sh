#!/usr/bin/env bash
# verify_step.sh — repository-owned per-step verification for pedant.
#
# Invoked by plan_loop.sh's `run_plan_loop_phase step` with these env vars:
#   PLAN_PATH                 — path to the plan file
#   PLAN_STEP                 — 1-indexed step number
#   PLAN_BASE_SHA             — commit SHA at plan start
#   PLAN_HEAD_SHA             — current commit SHA
#   CHANGED_FILES_PATH        — file listing paths changed since PLAN_BASE_SHA;
#                               passed by plan_loop and deliberately not read
#                               (see "Routing" below)
#   PROOF_OUTPUT_DIR          — per-invocation directory for phase artifacts
#   PLAN_TEST_SCOPE           — verbatim `test_scope:` frontmatter entries joined
#                               with single spaces (empty when absent). Every
#                               entry names a workspace member; any other name,
#                               a dependency's included, is a plan authoring
#                               bug (exit 64).
#   PLAN_ATTESTATION_BASELINE — pedant baseline attestation path
#   PLAN_ATTESTATION_CURRENT  — path the phase may write its current attestation to
#
# Set `VERIFY_STEP_LIST_ONLY=1` to print the generic route a step selects and
# run none of it. The listing is the route: every command is printed as
# `[verify_step] command: …` by the one function that would otherwise run it, so
# an operator reading a plan's matrix and the run executing it cannot disagree.
#
# Routing:
#   1. `PLAN_TEST_SCOPE` non-empty → fmt + clippy + test scoped to those crates.
#   2. `PLAN_TEST_SCOPE` empty → full workspace run, on every step.
#
# An empty scope means no narrowing (docs/testing.md, Verification Contract
# item 3), so no changed-file list can turn it into "nothing to verify". A route
# that sorted paths into Rust-relevant and not had to know every file a test
# reads, and it did not: `README.md`, the `.github/` scripts and workflows,
# `release-plz.toml`, `deny.toml`, and `test-support/` are all test inputs that
# lie outside the workspace members, and a change to any of them passed the step
# having compiled nothing.
#
# Commands mirror the [ci] identities in .manifest.toml, which in turn mirror
# .github/workflows/ci.yml. The root Cargo.toml is a virtual manifest, so bare
# `cargo clippy`/`cargo test` already cover every workspace member; neither
# `--workspace` nor `--all-targets` is added here. A step gate stricter than
# the freeze spends fix iterations on warnings CI would never enforce.
#
# Features: the generic route runs default features only. The `semantic` feature
# pulls the ra_ap_* tree, a ~10-minute build, so it runs solely in the [ci]
# matrix at the acceptance freeze. The accepted consequence: a step can pass here
# and the freeze's clippy_semantic / doc_semantic / test_configuration_2
# identities can still reject it. Semantic-only breakage therefore surfaces at
# closeout, not at the step that introduced it. Feature-specific proof commands
# remain in the external plan authority rather than a tracked route table.
#
# The lease is the manifest command's, not this script's: the outer wrapper
# serializes heavy builds and guards the volume reserve, and plan_loop hands
# each run an isolated per-RUN_ID CARGO_TARGET_DIR that cargo honors straight
# from the environment. Adding an inner lease here would deadlock against it.
#
# Cargo-output classification, the 75 status, and the aggregate-exit priority
# belong to cargo_infrastructure.sh, which the affected-workspace runner and the
# final-proof runner source too.
#
# Exit code: 0 = pass, 64 = plan/config error, 75 = infrastructure unavailable,
# other non-zero = verification failure. A workspace whose member list Cargo
# cannot read is a verification failure: the step broke a manifest, and the
# plan's frontmatter is not to blame for it.

set -uo pipefail

# `set -e` is deliberately off, so a failed `cd` here would leave `script_dir`
# empty, turn the `.` line into a silent no-op, and reduce `cargo_run` and its
# siblings to "command not found" — a step that verified nothing.
#
# `CDPATH` is cleared inside the substitution. Both callers invoke this script
# by a relative path, so `dirname` yields a bare relative directory, `cd` then
# consults `CDPATH`, and a match there both enters the wrong directory and
# prints it — leaving `script_dir` a two-line value naming another tree, which
# is where the classifier would be sourced from.
script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || script_dir=""
if [ -z "${script_dir}" ] || [ ! -r "${script_dir}/repository_check_lib.sh" ]; then
    echo "ERROR: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
    exit 75
fi
# The repository check library sources `cargo_infrastructure.sh` and guards
# that source itself. It owns the workspace member list this script validates a
# scope against, so the meaning of "workspace member" has one reader.
# shellcheck source-path=SCRIPTDIR
# shellcheck source=repository_check_lib.sh
. "${script_dir}/repository_check_lib.sh" || exit 75

# `cd ""` succeeds and stays put, so an empty ROOT cannot be caught by the `cd`
# alone: the step would verify whatever workspace the caller stood in and report
# that as this plan's result. Prove the path before entering it.
ROOT="$(CDPATH='' cd -- "${script_dir}/../.." && pwd)" || ROOT=""
if [ -z "${ROOT}" ] || ! cd -- "${ROOT}"; then
    echo "ERROR: cannot enter the repository root above ${script_dir}" >&2
    exit 75
fi

# `cargo_classify` reads its captures with ripgrep. Without rg it returns 127,
# the classifier's `if` reads false, and a full disk is reported as a code
# failure — the plan blamed for the machine. jq reads the member list a scope is
# validated against, so a machine without it cannot judge a scope at all.
require_tools cargo jq rg

# ---------- one route command, listed and then run ----------

# Print one command of the selected route, and run it unless listing only.
#
# The listing and the run are one statement rather than two tables that can
# drift: a command an operator reads in the matrix is the argv this function
# hands to the classifier.
plan_command() {
    local label="$1"
    shift
    printf '[verify_step] command: %s\n' "$*"
    if [ -n "${VERIFY_STEP_LIST_ONLY:-}" ]; then
        return 0
    fi
    cargo_run "${label}" "$@"
}

# ---------- parse and validate PLAN_TEST_SCOPE ----------
scope_rust=()
if [ -n "${PLAN_TEST_SCOPE:-}" ]; then
    # Verbatim test_scope: entries joined by single spaces
    # (plan_loop_test_scope_raw in plan_loop_verification.sh). Word-split on
    # IFS whitespace.
    for entry in ${PLAN_TEST_SCOPE}; do
        scope_rust+=("$entry")
    done
fi
# Validated against the workspace's own member list rather than by asking Cargo
# whether `-p <entry>` resolves. Cargo resolves a dependency's name to the locked
# registry package, so `tokio` passed that question, scoped the step to a crate
# this repository does not own, and proved nothing about it. And every way the
# question could fail read as "unknown crate", so a manifest the step itself had
# broken was blamed on the plan's frontmatter.
#
# `load_workspace_metadata` runs in this shell, so an unavailable machine leaves
# with 75 and a manifest Cargo cannot read leaves with 1, a verification
# failure, before any entry is judged.
if [ ${#scope_rust[@]} -gt 0 ]; then
    load_workspace_metadata
    members="$(workspace_members_excluding)" || members=""
    # An empty list would refuse every entry with 64 and send the operator to a
    # plan that is correct; the reader failed, not the plan.
    if [ "$(count_nonempty_lines "${members}")" -eq 0 ]; then
        echo "ERROR: cannot read this workspace's member list; no scope entry was judged" >&2
        exit 1
    fi
    missing=()
    for pkg in "${scope_rust[@]}"; do
        contains_line "${members}" "$pkg" || missing+=("$pkg")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        echo "ERROR: PLAN_TEST_SCOPE names unknown Rust crate(s): ${missing[*]}" >&2
        echo "       Workspace members: $(collapse_whitespace "${members}")" >&2
        echo "       Fix the test_scope frontmatter in ${PLAN_PATH:-the plan file}." >&2
        exit 64
    fi
fi

# ---------- workspace run (empty scope) ----------
if [ ${#scope_rust[@]} -eq 0 ]; then
    printf '[verify_step] plan: %s step %s route: generic (workspace, no scope)\n' \
        "${PLAN_PATH:-<unset>}" "${PLAN_STEP:-1}"
    plan_command fmt cargo fmt --check
    plan_command clippy cargo clippy --locked -- -D warnings
    plan_command test cargo test --locked
    exit "$(cargo_worst)"
fi

# ---------- scoped run ----------
printf '[verify_step] plan: %s step %s route: generic (scoped: %s)\n' \
    "${PLAN_PATH:-<unset>}" "${PLAN_STEP:-1}" "${scope_rust[*]}"
# fmt --check does not build, so the workspace check is cheap and matches what
# the freeze runs; cargo fmt has no useful per-package scoping here.
plan_command fmt cargo fmt --check
for pkg in "${scope_rust[@]}"; do
    plan_command "clippy_${pkg}" cargo clippy --locked -p "$pkg" -- -D warnings
    plan_command "test_${pkg}" cargo test --locked -p "$pkg"
done

exit "$(cargo_worst)"
