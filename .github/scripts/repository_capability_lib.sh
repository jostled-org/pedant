#!/usr/bin/env bash
# Sourced by repository_check_lib.sh for capability scans.

# Build pedant from this workspace and read a tree's capability profile into
# `CARGO_CAPTURE_OUTPUT`.
#
# Every capability check runs it twice — once over a sentinel mirror and once
# over the real tree — and one decision with several call sites is several places
# for it to drift to a `PATH` binary that is not this tree's.
#
# Routed through `cargo_capture` for the reason this file's header gives. A bare
# `cargo run` here left a registry outage or a full disk with 1 under the
# caller's `set -e`, and every one of these checks reports a 1 as the capability
# drift it is named for — the machine blamed on the source.
#
# The profile lands in the shared capture variable rather than on standard
# output, because `cargo_record` leaves the whole shell with 75 for an
# unavailable machine and a command substitution around this function would
# leave from a subshell instead.
read_pedant_capabilities() {
    cargo_capture pedant_capabilities cargo run --quiet -p pedant -- capabilities "$@"
}

# The same scan for a caller that reads the profile through a command
# substitution.
#
# Two forms for the reason `check_jq` and `assert_jq` are two forms. This one is
# taken in a subshell, so the 75 above reaches the caller as the substitution's
# own status; every caller of this form runs under `set -e`, which is what turns
# that status back into the exit the classifier intended. A failed scan replays
# cargo's message on the diagnostic stream, which the capture would otherwise
# hold and nobody would read.
pedant_capabilities() {
    local status=0
    read_pedant_capabilities "$@" || status=$?
    if [ "${status}" -ne 0 ]; then
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        return "${status}"
    fi
    printf '%s\n' "${CARGO_CAPTURE_OUTPUT}"
}

# The capabilities every sentinel names, and therefore the capabilities a caller
# may forbid.
#
# A forbid list is an `all` over what is normally an empty finding set, so a
# regressed detector would report nothing and the real scan would read as clean.
# The mirror is what makes the forbid half mean anything, and it can only mean
# anything for the capabilities it names. This repository is pedant, so those
# detectors are the source under change.
SENTINEL_CAPABILITIES='["file_read", "file_write", "process_exec", "network"]'

# The listing `read_rust_sources` left, one repository-relative path per line.
RUST_SOURCE_LISTING=""

# How many paths that listing holds.
RUST_SOURCE_COUNT=0

# List one tree's Rust sources and count them, leaving both above.
#
# Both callers need the same pair — the listing the sentinel mirror reproduces,
# and the count the mirror's own equality and the reach predicate are held to —
# and they derived the count two different ways. That divergence is not
# cosmetic: one of them read a ripgrep matcher failure as a count of zero and
# then printed "this tree holds no Rust source", a false statement about the
# repository from the guard whose whole purpose is refusing a vacuous result.
#
# The listing is captured before anything reads it. Feeding a reader from a
# process substitution puts `find` in a subshell whose exit status nothing
# observes, so a `find` that died after emitting one path would leave one path
# and a count of one, and `mirror_sentinels` would compare that against itself
# and pass.
#
# The count is then taken from the listing by `count_nonempty_lines`, which is
# the one counter in this repository for the reason its own comment gives.
#
# An empty tree is a count of zero and the caller's own refusal, not a failure
# here: the two callers say different things about it. Returning 1 means the
# listing could not be taken at all.
read_rust_sources() {
    local tree="$1"
    RUST_SOURCE_LISTING=""
    RUST_SOURCE_COUNT=0
    RUST_SOURCE_LISTING="$(find -- "${tree}" -type f -name '*.rs')" || return 1
    RUST_SOURCE_COUNT="$(count_nonempty_lines "${RUST_SOURCE_LISTING}")"
}

# Give every mirrored source one file that names each sentinel capability.
#
# The mirror is per file, not per directory: one sentinel per directory proves
# descent and says nothing about which files the scan then selects, and a
# discovery rule that skipped a file by name, extension case, or size would lose
# real source with no count to say so. The count is compared with the caller's
# own, so a mirror that covered fewer files than the profile ranges over fails
# here instead of narrowing the guard.
#
# The network sentinel connects to a hostname rather than an address literal.
# The literal-endpoint heuristic fires a second `network` finding on an
# IPv4-with-port string, and the reach counts are per distinct file for exactly
# that reason: a detector that fires twice on one line still counts once.
#
# The failures report and return rather than call `fail`: one caller folds a
# result into an aggregate exit and the other runs under `set -e`, so the
# decision belongs to each of them.
mirror_sentinels() {
    local mirror="$1" sources="$2" expected="$3" source written=0
    while IFS= read -r source; do
        [ -n "${source}" ] || continue
        mkdir -p "$(dirname -- "${mirror}/${source}")" || {
            echo "error: cannot mirror ${source}" >&2
            return 1
        }
        printf '%s\n' \
            'pub fn read(path: &str) -> std::io::Result<String> {' \
            '    std::fs::read_to_string(path)' \
            '}' \
            'pub fn write(path: &str) -> std::io::Result<()> {' \
            '    std::fs::write(path, "sentinel")' \
            '}' \
            'pub fn spawn() -> std::io::Result<std::process::Child> {' \
            '    std::process::Command::new("ls").spawn()' \
            '}' \
            'pub fn connect() -> std::io::Result<std::net::TcpStream> {' \
            '    std::net::TcpStream::connect("sentinel.invalid:80")' \
            '}' \
            >"${mirror}/${source}" || {
            echo "error: cannot write the sentinel for ${source}" >&2
            return 1
        }
        written=$((written + 1))
    done <<<"${sources}"
    if [ "${written}" -ne "${expected}" ]; then
        echo "error: mirrored ${written} sentinels for ${expected} sources, so the reach guard would not range over the real source set" >&2
        return 1
    fi
}

# Whether pedant reported every sentinel capability of every mirrored file.
#
# `$findings` is bound at the top because `all` rebinds `.` to the capability
# under test, which puts the document itself out of reach inside the body.
# `$expected` and `$capabilities` are jq variables the bindings below supply, so
# the single quotes keep the shell out of the program.
#
# Two forms for the reason `check_jq` and `assert_jq` are two forms: the proof
# runner folds a false result into its aggregate exit and the boundary check
# stops on it.
# shellcheck disable=SC2016
check_sentinel_reach() {
    local reach="$1" expected="$2" subject="$3"
    check_jq "${reach}" '
.findings as $findings
| $capabilities
| all(. as $capability
      | ([$findings[]
          | select(.capability == $capability)
          | .location.file]
         | unique
         | length) == $expected)
' \
        --argjson expected "${expected}" \
        --argjson capabilities "${SENTINEL_CAPABILITIES}" \
        -- \
        "error: pedant did not report every sentinel capability of every mirrored source." \
        "Expected ${expected} distinct files for each of ${SENTINEL_CAPABILITIES} —" \
        "one per source of ${subject}. The clean profile below would be vacuous," \
        "so it is not trusted."
}

# Fail unless pedant reported every sentinel capability of every mirrored file.
assert_sentinel_reach() {
    check_sentinel_reach "$@" || exit 1
}

# The listing every named tree's Rust sources form, one path per line.
TREE_SOURCE_LISTING=""

# How many paths that listing holds.
TREE_SOURCE_COUNT=0

# List several trees' Rust sources and count them, leaving both above.
#
# Each tree is guarded and refused on its own, so a tree that is gone and a tree
# that is empty are named rather than folded into one total. An empty tree has
# no capability to report, so a profile read over it would pass without
# constraining anything — the vacuous result every one of these checks exists to
# refuse.
#
# The three capability checks state their trees and nothing else, because the
# loop that reads them was byte-identical in the two that read more than one.
collect_tree_sources() {
    local tree
    TREE_SOURCE_LISTING=""
    TREE_SOURCE_COUNT=0
    for tree in "$@"; do
        if [ ! -d "${tree}" ]; then
            echo "error: ${tree} is missing from the repository." >&2
            exit 1
        fi
        read_rust_sources "${tree}" || {
            echo "error: cannot list the Rust sources of ${tree}." >&2
            exit 1
        }
        if [ "${RUST_SOURCE_COUNT}" -eq 0 ]; then
            echo "error: ${tree} holds no Rust source." >&2
            echo "An empty tree has no capability to report, so the profile below would" >&2
            echo "pass without constraining anything." >&2
            exit 1
        fi
        TREE_SOURCE_COUNT=$((TREE_SOURCE_COUNT + RUST_SOURCE_COUNT))
        TREE_SOURCE_LISTING="${TREE_SOURCE_LISTING}${RUST_SOURCE_LISTING}"$'\n'
    done
}

# Fail unless pedant's detectors reach every source of every named tree.
#
# Every source is mirrored under one temporary root as a sentinel naming all
# four capabilities, and the scan must come back with every one of them for
# every mirrored file. Without that, the forbid half of a profile is an `all`
# over what is normally an empty finding set, and a regressed detector would
# satisfy it by reporting nothing at all.
#
# The mirror is removed on exit. One trap covers it, so a caller states its
# trees and nothing else.
assert_capability_detectors_live() {
    local subject="$1"
    shift
    if [ "$#" -eq 0 ]; then
        echo "error: ${subject} names no tree, so the scan would range over nothing." >&2
        exit 1
    fi
    collect_tree_sources "$@"

    local mirror tree mirrored=()
    mirror="$(mktemp -d)" || {
        echo "error: cannot open a temporary root for the sentinel mirror." >&2
        exit 1
    }
    # The path is expanded as the trap is set, not as it fires: `mirror` is a
    # local, and a trap that read it after this function returned would reach an
    # unset name and remove the working directory instead.
    # shellcheck disable=SC2064
    trap "rm -rf -- \"${mirror}\"" EXIT

    mirror_sentinels "${mirror}" "${TREE_SOURCE_LISTING}" "${TREE_SOURCE_COUNT}" || exit 1

    for tree in "$@"; do
        mirrored+=("${mirror}/${tree}")
    done
    # Read in this shell rather than through a command substitution, so a
    # registry outage or a full disk during the sentinel scan leaves with the
    # classifier's 75 instead of being reported as a detector that went quiet.
    local reach
    read_pedant_capabilities "${mirrored[@]}" || {
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        echo "error: pedant could not scan the sentinel mirror of ${subject}." >&2
        exit 1
    }
    reach="${CARGO_CAPTURE_OUTPUT}"
    assert_sentinel_reach "${reach}" "${TREE_SOURCE_COUNT}" "${subject}"
}

# Fail unless a profile reports file reads alone, all of them under one tree.
#
# Arguments after the subject are further lines of the failure report, so a
# caller can say what its other trees are for.
#
# The path predicate is segment-anchored, so a repository-relative finding and
# an absolute one both resolve to the same tree, and the tree reaches jq as a
# bound variable rather than spliced into the program text.
#
# The `any` conjunct is what keeps the `all` from being vacuous: a scan that
# opened nothing reports nothing, and nothing satisfies `all`.
# shellcheck disable=SC2016
assert_only_file_read_under() {
    local profile="$1" tree="$2" subject="$3"
    shift 3
    assert_jq "${profile}" '
all(.findings[];
     .capability == "file_read"
     and (.location.file | test($anchor)))
and any(.findings[];
     .capability == "file_read"
     and (.location.file | test($anchor)))
' \
        --arg anchor "(^|/)${tree}/" \
        -- \
        "error: the ${subject} capability profile drifted." \
        "Expected only file_read findings, every one under ${tree}," \
        "and at least one such finding." \
        "$@"
}

# Require reads, revision hashes and a monotonic timer. Check both the
# timer import and its call by their source spelling. A wall clock or a
# process launch fails. Each expected kind must appear in the real tree.
# shellcheck disable=SC2016
assert_only_read_digest_and_elapsed_under() {
    local profile="$1" tree="$2" subject="$3"
    shift 3
    assert_jq "${profile}" '
def admitted:
    .capability == "file_read"
    or .capability == "crypto"
    or (.capability == "system_time" and (.evidence == $monotonic or .evidence == "Instant::now"));
all(.findings[]; admitted and (.location.file | test($anchor)))
and any(.findings[]; .capability == "file_read" and (.location.file | test($anchor)))
and any(.findings[]; .capability == "crypto" and (.location.file | test($anchor)))
and any(.findings[]; .capability == "system_time" and (.location.file | test($anchor)))
' \
        --arg anchor "(^|/)${tree}/" \
        --arg monotonic "std::time::Instant" \
        -- \
        "error: the ${subject} capability profile drifted." \
        "Expected only file_read, crypto and" \
        "std::time::Instant findings, every one under ${tree}, and at least one" \
        "of each." \
        "$@"
}

# Fail unless a profile reports nothing at all.
#
# The claim a pure tree makes: it takes source text and returns a span, so it
# opens no path, writes nothing, spawns nothing, reaches no network, and asks no
# clock. There is no `any` conjunct to keep this honest, because the claim is
# that there is nothing to find — so the whole non-vacuity argument is
# `assert_capability_detectors_live`, which says the four detectors that would
# have reported are live over exactly these files.
#
# Arguments after the subject are further lines of the failure report.
assert_no_capability_under() {
    local profile="$1" subject="$2"
    shift 2
    assert_jq "${profile}" '(.findings | length) == 0' \
        -- \
        "error: the ${subject} capability profile drifted." \
        "Expected no finding at all." \
        "$@"
}
