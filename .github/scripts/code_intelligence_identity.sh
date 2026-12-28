#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# The identity every profile claims for one empty repository.
#
# Empty on purpose: equal admitted bytes, equal authorities, equal limits, and
# equal project keys in every row, so the only thing left to differ is the pair
# of language vectors the profile selects. The predicate itself asserts that its
# own vectors are the ones its features state; what only a caller running all
# profiles can assert is how those vectors relate, which is the table below.
# ---------------------------------------------------------------------------

# The exact public predicate every identity row runs.
readonly IDENTITY_PREDICATE="code_intelligence_revision_language_profiles_change_identity"

# The one runner that resolves a bare predicate to a single libtest identity.
#
# Repository-relative, because `cd_repo_root` already ran: a copy of this script
# somewhere else still reaches the runner this repository owns.
readonly IDENTITY_RUNNER=".github/scripts/run_exact_rust_test.sh"

# One line per row: `<label>|<key>|<revision>`.
IDENTITY_STATES=""

# The one receipt path every identity row writes through.
IDENTITY_RECEIPT=""

# Open that path and remove it however this run ends.
#
# One path with one trap rather than one `mktemp` per row. This script runs
# under `set -euo pipefail`, so a row that failed between its own `mktemp` and
# its own `rm` — a `cat` of an unreadable receipt is enough — left the file in
# `TMPDIR`, and an interrupt anywhere in the row loop left one too. The
# receipt is a fixed one-line document that the predicate rewrites in full, so the
# table needs one file and not one for each row.
#
# This script opens one receipt rather than a fixture tree, so it owns the
# receipt and its cleanup directly.
open_identity_receipt() {
    IDENTITY_RECEIPT="$(mktemp "${TMPDIR:-/tmp}/code-intelligence-identity.XXXXXX")" || exit 75
    trap 'rm -f -- "${IDENTITY_RECEIPT}"' EXIT
    trap 'exit 130' HUP INT TERM
}

# Run one profile's identity predicate and record what it claimed.
#
# The feature selection is the shared table's, in the exact-test runner's own
# vocabulary. Spelled here, this row was the third of four copies and the one
# that had already drifted: it hand-listed eight feature names because the
# runner had no `all` token, so a ninth crate feature would have dropped out of
# this row while the compile and liveness sections picked it up through
# `--all-features`.
identity_row() {
    local label="$1" profile
    code_intelligence_require_profile "${label}"
    profile="${CODE_INTELLIGENCE_PROFILE}"
    IDENTITY_PROFILES="${IDENTITY_PROFILES}${label}
"
    printf '[code-intelligence-identity] %s: %s\n' "${label}" "${profile}"

    # Truncated before the run, not after: the path is shared across rows, so a
    # predicate that exited 0 without writing would otherwise leave the previous
    # row's receipt to be read as this row's identity.
    : > "${IDENTITY_RECEIPT}"

    local status=0 output
    output="$(PEDANT_CODE_INTELLIGENCE_RECEIPT="${IDENTITY_RECEIPT}" \
        "${IDENTITY_RUNNER}" pedant-snippet interfaces "${profile}" "${IDENTITY_PREDICATE}" 2>&1)" \
        || status=$?
    if [ "${status}" -eq 75 ]; then
        printf '%s\n' "${output}" >&2
        exit 75
    fi
    if [ "${status}" -ne 0 ]; then
        printf '%s\n' "${output}" >&2
        violation "${label} did not state an identity"
        return
    fi

    local line languages coverage revision key
    line="$(cat -- "${IDENTITY_RECEIPT}")"

    # The receipt's shape is matched before any field is split out of it,
    # because `${line##* revision=}` is a no-op when the pattern is absent. A
    # predicate that stopped writing the revision therefore left `revision`
    # holding the whole `languages=… coverage=…` text — never empty, so the
    # emptiness guard below could not fire, and derived from the same two
    # vectors as the key, so equal keys carried equal "revisions" and different
    # keys carried different ones. `compare_identities` then passed every row on
    # a receipt that stated no identity at all: the exact regression this
    # section exists to catch, read as clean.
    case "${line}" in
        "languages="*" coverage="*" revision="*) ;;
        *)
            violation "${label} left no readable receipt: ${line}"
            return
            ;;
    esac

    languages="${line#languages=}"
    languages="${languages%% *}"
    coverage="${line#* coverage=}"
    coverage="${coverage%% *}"
    revision="${line##* revision=}"
    # The shape says the three field names are present and in order; this says
    # each one carries a value.
    if [ -z "${languages}" ] || [ -z "${coverage}" ] || [ -z "${revision}" ]; then
        violation "${label} left no readable receipt: ${line}"
        return
    fi
    key="${languages}-${coverage}"
    IDENTITY_STATES="${IDENTITY_STATES}${label}|${key}|${revision}
"
    printf '[code-intelligence-identity] %s: revision=%s vector=%s\n' \
        "${label}" "${revision}" "${key}"
}

check_identity_pair() {
    local left_label="$1" left_key="$2" left_revision="$3"
    local right_label="$4" right_key="$5" right_revision="$6"
    if [ "${left_key}" = "${right_key}" ] && [ "${left_revision}" != "${right_revision}" ]; then
        violation "${left_label} and ${right_label} state the same language vector and different identities"
    fi
    if [ "${left_key}" != "${right_key}" ] && [ "${left_revision}" = "${right_revision}" ]; then
        violation "${left_label} and ${right_label} state different language vectors and the same identity"
    fi
}

# Hold every recorded pair to the two rules the claim states.
#
# The floor is the shared table's own length rather than a written-down number.
# A new profile has to state an identity like every other one, and a
# number typed beside the rows would keep admitting the table it was written to
# close.
compare_identities() {
    local recorded=0 stated
    local left_label left_key left_revision right_label right_key right_revision
    stated="$(count_nonempty_lines "$(code_intelligence_profile_labels)")"

    while IFS='|' read -r left_label left_key left_revision; do
        [ -n "${left_label}" ] || continue
        recorded=$((recorded + 1))
        while IFS='|' read -r right_label right_key right_revision; do
            [ -n "${right_label}" ] || continue
            [ "${right_label}" != "${left_label}" ] || continue
            check_identity_pair "${left_label}" "${left_key}" "${left_revision}" \
                "${right_label}" "${right_key}" "${right_revision}"
        done <<< "${IDENTITY_STATES}"
    done <<< "${IDENTITY_STATES}"

    [ "${recorded}" -eq "${stated}" ] \
        || violation "the identity table recorded ${recorded} of ${stated} profiles"
}

if [ "${SECTION}" = "all" ] || [ "${SECTION}" = "identity" ]; then

open_identity_receipt

identity_row snippet-no-features
identity_row snippet-lang-rust
identity_row snippet-lang-go
identity_row snippet-lang-python
identity_row snippet-lang-javascript
identity_row snippet-lang-typescript
identity_row snippet-lang-bash
identity_row snippet-lang-kotlin
identity_row snippet-graph-rust
identity_row snippet-graph-go
identity_row snippet-lang-cpp
identity_row snippet-lang-cuda
identity_row snippet-lang-hip
identity_row snippet-lang-java
identity_row snippet-lang-csharp
identity_row snippet-graph-ecmascript
identity_row snippet-graph-python
identity_row snippet-graph-cpp
identity_row snippet-graph-cuda
identity_row snippet-graph-hip
identity_row snippet-graph-java
identity_row snippet-graph-kotlin
identity_row snippet-graph-csharp
identity_row snippet-graph-bash
identity_row snippet-combined
identity_row snippet-default
identity_row snippet-all-features

code_intelligence_assert_every_profile_ran \
    "${IDENTITY_PROFILES}" "the code-intelligence identity table"
compare_identities

fi
