#!/usr/bin/env bash
#
# verify_step_selftest.sh — clean-clone tests for the generic step verifier.
#
# The verifier is repository tooling, so this test uses only tracked files and
# synthetic temporary inputs. Completed or active plan files are lifecycle
# state and are never test fixtures here.

set -uo pipefail

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || SCRIPT_DIR=""
if [ -z "${SCRIPT_DIR}" ] || [ ! -x "${SCRIPT_DIR}/verify_step.sh" ]; then
    echo "error: cannot resolve the executable verifier beside ${BASH_SOURCE[0]}" >&2
    exit 75
fi

ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/../.." && pwd)" || ROOT=""
if [ -z "${ROOT}" ]; then
    echo "error: cannot resolve the repository root above ${SCRIPT_DIR}" >&2
    exit 75
fi

VERIFIER="${SCRIPT_DIR}/verify_step.sh"
SYNTHETIC_PLAN="synthetic-plan"

TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/verify-step-selftest.XXXXXX")" || exit 75
cleanup() { rm -rf -- "${TEST_ROOT}"; }
interrupted() { exit 130; }
trap cleanup EXIT
trap interrupted HUP INT TERM

failures=0
fail() {
    printf 'FAIL: %s\n' "$1" >&2
    failures=$((failures + 1))
}

ROW_STATUS=0
ROW_OUTPUT=""
ROW_SCOPE=""
ROW_CHANGED_FILES=""
run_verifier() {
    local plan="$1" step="$2"
    shift 2
    ROW_STATUS=0
    ROW_OUTPUT="$(
        cd -- "${ROOT}" || exit 75
        env "$@" \
            PLAN_PATH="${plan}" \
            PLAN_STEP="${step}" \
            PLAN_TEST_SCOPE="${ROW_SCOPE}" \
            CHANGED_FILES_PATH="${ROW_CHANGED_FILES}" \
            PROOF_OUTPUT_DIR="" \
            "${VERIFIER}" 2>&1
    )" || ROW_STATUS=$?
    ROW_SCOPE=""
    ROW_CHANGED_FILES=""
}

matching_lines() {
    local capture="$1" pattern="$2" found status=0
    found="$(rg -e "${pattern}" <<< "${capture}")" || status=$?
    case "${status}" in
        0) printf '%s\n' "${found}" ;;
        1) ;;
        *)
            echo "error: rg exited ${status}; the selftest could not inspect verifier output" >&2
            exit 1
            ;;
    esac
}

commands_of() {
    matching_lines "$1" '^\[verify_step\] command: '
}

test_generic_route_is_nonempty_and_locked() {
    local listing line
    run_verifier "${SYNTHETIC_PLAN}" 1 VERIFY_STEP_LIST_ONLY=1
    [ "${ROW_STATUS}" -eq 0 ] || fail "generic listing must pass, got ${ROW_STATUS}"
    case "${ROW_OUTPUT}" in
        *"route: generic (workspace, no scope)"*) ;;
        *) fail "generic listing must select the workspace route" ;;
    esac
    listing="$(commands_of "${ROW_OUTPUT}")"
    [ -n "${listing}" ] || fail "generic route must list commands"
    while IFS= read -r line; do
        [ -n "${line}" ] || continue
        case "${line}" in
            *"cargo test --locked"* | *"cargo clippy --locked"*) ;;
            *) fail "generic route runs an unpinned build: ${line}" ;;
        esac
    done <<< "$(matching_lines "${listing}" 'cargo (test|clippy) ')"
}

# Require the last row to have selected the workspace route with commands.
expect_workspace_route() {
    local subject="$1"
    [ "${ROW_STATUS}" -eq 0 ] || fail "${subject}: listing must pass, got ${ROW_STATUS}"
    case "${ROW_OUTPUT}" in
        *"route: generic (workspace, no scope)"*) ;;
        *) fail "${subject} must select workspace verification" ;;
    esac
    [ -n "$(commands_of "${ROW_OUTPUT}")" ] || fail "${subject} must list verification commands"
}

# List the route a step after the first selects for one changed path.
route_for_changed_path() {
    local changed="${TEST_ROOT}/changed-files"
    printf '%s\n' "$1" > "${changed}" || return 1
    ROW_CHANGED_FILES="${changed}"
    run_verifier "${SYNTHETIC_PLAN}" 2 VERIFY_STEP_LIST_ONLY=1
}

test_rust_change_selects_workspace_verification() {
    route_for_changed_path pedant/src/main.rs || {
        fail "cannot create Rust change fixture"
        return
    }
    expect_workspace_route "Rust change"
}

# An empty scope means no narrowing, so it must never select zero tests
# (docs/testing.md, Verification Contract item 3). "Documentation" is no class
# the router can prove untested: `README.md` is read by a pedant-core test.
test_empty_scope_never_selects_nothing() {
    local path
    for path in README.md CHANGELOG.md; do
        route_for_changed_path "${path}" || {
            fail "cannot create documentation change fixture for ${path}"
            return
        }
        expect_workspace_route "documentation-only change to ${path}"
    done
}

# `test-support/` holds the process guard every package's tests run under. It
# is outside the workspace, but a change to it changes what those tests do.
test_test_support_change_selects_workspace_verification() {
    route_for_changed_path test-support/process-guard/src/lib.rs || {
        fail "cannot create test-support change fixture"
        return
    }
    expect_workspace_route "test-support change"
}

test_scoped_route_is_locked() {
    local listing
    ROW_SCOPE="pedant-snippet"
    run_verifier "${SYNTHETIC_PLAN}" 2 VERIFY_STEP_LIST_ONLY=1
    [ "${ROW_STATUS}" -eq 0 ] || fail "scoped listing must pass, got ${ROW_STATUS}"
    listing="$(commands_of "${ROW_OUTPUT}")"
    case "${listing}" in
        *"cargo clippy --locked -p pedant-snippet -- -D warnings"*) ;;
        *) fail "scoped route must pin Clippy" ;;
    esac
    case "${listing}" in
        *"cargo test --locked -p pedant-snippet"*) ;;
        *) fail "scoped route must pin tests" ;;
    esac
}

# Install a fake Cargo in its own directory that prints the transcript read
# from standard input to stderr and exits with one status. The transcript is
# the caller's evidence, so it is replayed through a quoted heredoc, verbatim.
install_fake_cargo() {
    local bin="$1" status="$2" transcript
    transcript="$(cat)" || return 1
    mkdir -p -- "${bin}" || return 1
    {
        printf '%s\n' '#!/usr/bin/env bash' "cat >&2 <<'TRANSCRIPT'"
        printf '%s\n' "${transcript}" 'TRANSCRIPT' "exit ${status}"
    } > "${bin}/cargo" || return 1
    chmod +x "${bin}/cargo" || return 1
}

install_unavailable_cargo() {
    install_fake_cargo "$1" 1 <<'TRANSCRIPT'
error: No space left on device (os error 28)
TRANSCRIPT
}

test_cargo_failures_are_classified() {
    local bin="${TEST_ROOT}/bin-unavailable"
    install_unavailable_cargo "${bin}" || {
        fail "cannot install fake Cargo"
        return
    }

    run_verifier "${SYNTHETIC_PLAN}" 1 "PATH=${bin}:${PATH}"
    [ "${ROW_STATUS}" -eq 75 ] || fail "workspace verification must classify infrastructure as 75, got ${ROW_STATUS}"

    ROW_SCOPE="pedant-snippet"
    run_verifier "${SYNTHETIC_PLAN}" 2 "PATH=${bin}:${PATH}"
    [ "${ROW_STATUS}" -eq 75 ] || fail "scope validation must classify infrastructure as 75, got ${ROW_STATUS}"
}

# Exit 64 means the plan named a crate the workspace does not have, and the
# refusal names that entry alone. The real workspace answers: its member list
# is what the scope is checked against, and reading it builds nothing.
#
# A dependency is no workspace crate. Cargo resolves `-p tokio` to the locked
# registry package, so a check that asked Cargo whether the name resolves would
# accept it, scope the step to a crate this repository does not own, and pass.
test_unknown_scope_crate_is_a_plan_error() {
    local scope
    for scope in no-such-crate tokio "pedant-snippet tokio"; do
        ROW_SCOPE="${scope}"
        run_verifier "${SYNTHETIC_PLAN}" 2 VERIFY_STEP_LIST_ONLY=1
        [ "${ROW_STATUS}" -eq 64 ] || fail "scope [${scope}] names a non-member and must exit 64, got ${ROW_STATUS}"
        case "${ROW_OUTPUT}" in
            *"names unknown Rust crate(s): ${scope##* }"$'\n'*) ;;
            *) fail "scope [${scope}] must be refused for ${scope##* } alone" ;;
        esac
        [ -z "$(commands_of "${ROW_OUTPUT}")" ] || fail "scope [${scope}] must list no command before the refusal"
    done
}

# A workspace the step broke is a verification failure, not a plan that named
# a crate wrongly. Exit 64 here blames the plan's frontmatter for the code.
test_broken_workspace_is_not_an_unknown_crate() {
    local bin="${TEST_ROOT}/bin-broken-manifest"
    install_fake_cargo "${bin}" 101 <<'TRANSCRIPT' || {
error: unclosed table, expected `]`
 --> pedant-snippet/Cargo.toml:5:14
error: failed to load manifest for workspace member `pedant-snippet`
TRANSCRIPT
        fail "cannot install fake Cargo"
        return
    }
    ROW_SCOPE="pedant-snippet"
    run_verifier "${SYNTHETIC_PLAN}" 2 VERIFY_STEP_LIST_ONLY=1 "PATH=${bin}:${PATH}"
    case "${ROW_STATUS}" in
        0 | 64 | 75) fail "a broken workspace must be a verification failure, got ${ROW_STATUS}" ;;
    esac
    case "${ROW_OUTPUT}" in
        *"names unknown Rust crate"*) fail "a broken workspace must not be reported as an unknown crate" ;;
    esac
}

test_generic_route_is_nonempty_and_locked
test_rust_change_selects_workspace_verification
test_empty_scope_never_selects_nothing
test_test_support_change_selects_workspace_verification
test_scoped_route_is_locked
test_cargo_failures_are_classified
test_unknown_scope_crate_is_a_plan_error
test_broken_workspace_is_not_an_unknown_crate

if [ "${failures}" -ne 0 ]; then
    printf 'verify_step_selftest: %s row(s) failed\n' "${failures}" >&2
    exit 1
fi

printf 'verify_step_selftest: PASS\n'
