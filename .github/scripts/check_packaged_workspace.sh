#!/usr/bin/env bash
#
# check_packaged_workspace.sh — compile the eight release archives the way a
# registry consumer receives them.
#
# `cargo check` in this repository proves nothing about publication. Every
# first-party edge resolves through a path dependency here, so a member may use
# an API that its packaged requirement will never carry; packaging replaces
# those paths with registry requirements, and the mistake surfaces only after
# the version is immutable. This proof stages the release the way finalization
# will squash it, lets release-plz generate every version and requirement,
# packages all eight members, and compiles the extracted archives against each
# other under exactly those generated requirements. It then installs the
# navigation product out of its own archive and asks it every question it
# publishes, over a mixed-language repository this run wrote outside the
# checkout, through both the command line and a real stdio MCP session — because
# a release that compiles and cannot answer is a release nobody can use.
#
# It owns its clone, its tool root, its archives, and its generated workspace.
# It releases all but the tool root on success, failure, and interruption; that
# one it keeps, inside the target and named for both pinned revisions, because
# rebuilding it is most of a cold run and it is what a later run reads its warm
# state from. It never writes a commit, tag, manifest, lockfile, or changelog
# into the caller's repository, and it never deletes the runner's registry cache
# or the caller's target root.
#
# Independently pinned tools are not the pinned GitHub action. This proof says
# the packaged graph compiles; the release workflow remains the publication
# authority.
#
# Two stages, because building the two pinned tools from source costs 1,429
# measured seconds against a 1,200-second verification slice, and five times
# what the release proof itself costs. `<repository-root> --install-tools
# <tool>` builds one of them into a revision-named root inside the caller's
# target and stops; `<repository-root>` alone runs the release proof, which asks
# those binaries their versions and is held to the warm budget they earn. Any
# stage run alone is still correct: a proof that finds no pinned build makes one
# and pays the cold budget for it.
#
# Exit 0 clean, 75 when the machine could not do the work, non-zero otherwise.

set -euo pipefail

# The revisions this proof builds, and the versions those revisions must be.
# A tag moves; a commit does not, and a proof whose tooling drifts silently
# stops describing the release it claims to.
RELEASE_PLZ_VERSION="0.3.160"
RELEASE_PLZ_REVISION="7e38e7a93dff31bbf6312400f79b9de36e8d3834"
SEMVER_CHECKS_VERSION="0.48.0"
SEMVER_CHECKS_REVISION="c9d2ce641c044846899ade23a34d3d5f40341ce9"
readonly RELEASE_PLZ_VERSION RELEASE_PLZ_REVISION
readonly SEMVER_CHECKS_VERSION SEMVER_CHECKS_REVISION

# The one breaking commit the isolated clone carries, and the identity that
# writes it. release-plz reads conventional-commit subjects to choose the next
# version, so the proof must show it the subject finalization will squash to
# rather than the checkpoint history this branch actually holds.
PROOF_COMMIT_SUBJECT="feat!: implement code-intelligence-index-and-surfaces"
RELEASE_STAGING_SUBJECT="chore: stage the release-plz update"
PROOF_IDENTITY_NAME="pedant packaged workspace proof"
PROOF_IDENTITY_EMAIL="packaged-workspace-proof@pedant.invalid"
readonly PROOF_COMMIT_SUBJECT RELEASE_STAGING_SUBJECT
readonly PROOF_IDENTITY_NAME PROOF_IDENTITY_EMAIL

RELEASE_PACKAGE_COUNT=8
STAGING_PREFIX="pedant-packaged-workspace"
readonly RELEASE_PACKAGE_COUNT STAGING_PREFIX

# The navigation product this release ships, the binary installing it produces,
# and how many tools that binary serves.
#
# Three statements because they are three facts. A workspace whose binary is not
# named for its package would still install correctly and the journey would look
# for something that is not there. And the tool count is the product's own, not
# the release's package count: eight tools and eight packages agree today by
# coincidence, so a ninth published package borrowed as a tool count would refuse
# a correct listing and name a package total while doing it.
#
# Compiling the archives says the release links. It does not say the product an
# operator installs out of them can index a repository and answer a question,
# which is the whole reason this release exists — so the proof installs that
# binary and asks it, over a repository of its own outside the caller's
# checkout.
NAVIGATION_PACKAGE="pedant-snippet"
NAVIGATION_BINARY="pedant-snippet"
NAVIGATION_TOOL_COUNT=8
readonly NAVIGATION_PACKAGE NAVIGATION_BINARY NAVIGATION_TOOL_COUNT

# Where the pinned tools live, and what each stage is allowed to cost.
#
# The tool root sits inside the caller's target root and is named for both
# pinned revisions, because it is the warm claim and a claim has to be checkable.
# `cargo install` moves its binary out of the build directory, so nothing under
# `release/` survives to be asked; what survives is whatever the installation
# root kept. Naming that root for the revisions means a moved pin is a different
# root rather than a stale binary, and a pruned or copied target answers the
# same probe honestly: the binaries are there and pinned, or the run is cold.
#
# Every number below came off a measured run against an empty target root
# rather than off an estimate, and carries headroom over what that run cost. A
# budget nobody measured is discovered by the first genuinely cold caller, and
# a proof that cannot meet its own ceiling proves nothing about the release.
#
# Measured cold, empty target: cargo-semver-checks 836s and 808,620KiB,
# release-plz 593s and 1,476,192KiB, the release proof over those 266s and
# 925,252KiB, owned staging peaking at 92,528KiB.
#
# The packaged journey adds one debug installation of the navigation product,
# measured against an empty target at 11s and 473,428KiB on a ten-core Apple
# silicon host, under the same profile the stage states rather than the caller's.
# That is why the ceilings below are unchanged: the warm pair still holds the
# release proof and the journey together with room, and a budget raised for work
# nobody measured is a budget that no longer refuses anything.
TOOL_ROOT_NAME=".pedant-packaged-workspace-7e38e7a-c9d2ce64.tools"
INSTALL_RUNTIME_BUDGET_SECONDS=1100
INSTALL_TARGET_BUDGET_KIB=2097152
COLD_RUNTIME_BUDGET_SECONDS=2100
WARM_RUNTIME_BUDGET_SECONDS=600
COLD_TARGET_BUDGET_KIB=5242880
WARM_TARGET_BUDGET_KIB=2097152
OWNED_TEMP_BUDGET_KIB=1048576
readonly TOOL_ROOT_NAME
readonly INSTALL_RUNTIME_BUDGET_SECONDS INSTALL_TARGET_BUDGET_KIB
readonly COLD_RUNTIME_BUDGET_SECONDS WARM_RUNTIME_BUDGET_SECONDS
readonly COLD_TARGET_BUDGET_KIB WARM_TARGET_BUDGET_KIB OWNED_TEMP_BUDGET_KIB

REQUIRED_TOOLS="cargo cat cp date dirname du env git jq mkdir mktemp rg rm tar"
readonly REQUIRED_TOOLS

# `CDPATH` is cleared inside the substitution: `dirname` yields a bare relative
# path for a script invoked by a relative path, `cd` then consults `CDPATH`, and
# a match there both enters the wrong directory and prints it — leaving
# `script_dir` a two-line value naming a tree this repository does not own.
#
# Emptiness alone cannot catch a `dirname` that failed: `cd -- ""` succeeds and
# stays put, so `script_dir` comes back non-empty and names whatever directory
# the caller stood in — and the proof would then anchor its repository root two
# levels above that. The classifier's presence beside the script is what says
# the resolution landed here.
script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || script_dir=""
if [ -z "${script_dir}" ] || [ ! -r "${script_dir}/cargo_infrastructure.sh" ]; then
    echo "error: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
    exit 75
fi
readonly script_dir
# shellcheck source-path=SCRIPTDIR
# shellcheck source=cargo_infrastructure.sh
. "${script_dir}/cargo_infrastructure.sh" || exit 75

# Everything this run owns or measures. Named before the first trap, because a
# handler that fires between two assignments must still be able to read them.
repository_root=""
target_root=""
staging_root=""
clone_root=""
tool_root=""
archive_root=""
workspace_root=""
staged_metadata=""
archive_metadata=""
clone_branch=""
release_order=()
release_order_json="[]"
release_versions=()
staged_version=""
inbound_packages=""
journey_root=""
journey_install_root=""
journey_binary=""
journey_revision=""
journey_answers=0
start_seconds=0
target_start_kib=0
temp_peak_kib=0
warm_state="cold"

# This tree is wrong.
fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

# This machine could not do the work, which is a different answer and a
# different retry. The classifier owns the status; this owns the wording.
unavailable() {
    printf 'error: %s\n' "$1" >&2
    exit "${CARGO_INFRASTRUCTURE_STATUS}"
}

# Run one external operation, classify it, and stop the proof if it failed.
#
# `cargo_run` folds an ordinary failure into the aggregate and continues, which
# is right for a batch of independent checks and wrong here: every later stage
# reads what the failed one was supposed to produce, so a proof that carried on
# would report a second, invented failure instead of the real first one.
run_classified() {
    cargo_run "$@"
    local worst
    worst="$(cargo_worst)"
    test "${worst}" -eq 0 || exit "${worst}"
}

# The same, for an operation whose output this proof has to read rather than
# replay. The transcript still reaches the operator and still reaches the
# classifier; only its destination differs.
#
# The classifier is handed the diagnostic stream alone, because that is where
# every infrastructure signature is written and the other stream is a metadata
# document this proof would otherwise slurp into a shell variable to grep. A
# stream that cannot be read at all is an unavailable machine: the redirect that
# was supposed to create it is the first thing an exhausted volume takes away,
# and reading that as an ordinary failure is the one mistake the classifier
# exists to prevent.
capture_classified() {
    local label="$1"
    local destination="$2"
    shift 2
    local status=0
    "$@" > "${destination}" 2> "${destination}.err" || status=$?
    cat -- "${destination}.err" >&2 \
        || unavailable "the ${label} transcript could not be read."
    cargo_receipt "${label}" "${destination}.err"
    local classified
    classified="$(cargo_classify "${status}" "${destination}.err")"
    cargo_record "${classified}"
    local worst
    worst="$(cargo_worst)"
    test "${worst}" -eq 0 || exit "${worst}"
}

# shellcheck source-path=SCRIPTDIR
# shellcheck source=packaged_workspace_stage.sh
. "${script_dir}/packaged_workspace_stage.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=packaged_workspace_archives.sh
. "${script_dir}/packaged_workspace_archives.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=packaged_workspace_journey.sh
. "${script_dir}/packaged_workspace_journey.sh"

# One directory's size, in kibibytes.
directory_kib() {
    local reported
    reported="$(du -sk -- "$1" | rg -N -o '^[0-9]+')" \
        || unavailable "the size of $1 could not be measured."
    printf '%s\n' "${reported}"
}

# The largest this run's own staging ever got.
measure_owned_temp() {
    local current
    current="$(directory_kib "${staging_root}")"
    if [ "${current}" -gt "${temp_peak_kib}" ]; then
        temp_peak_kib="${current}"
    fi
}

# The wall clock, read through the tool rather than through the shell.
#
# An external clock is a clock this script does not control, which is what lets
# a lifecycle row hand it one that jumps. The runtime refusal below is minutes
# away from anything a test can afford to wait for, and a refusal nobody can
# reach is a refusal nobody has checked.
now_seconds() {
    date +%s
}

# Whether this target root already holds the pinned tool builds.
#
# Asked of the binaries, not of a marker file. A file saying the tools are here
# is a claim; a pruned target, or one copied out of another tree, keeps the
# claim and loses the tools, and the run that believed it would be held to the
# warm budget for a quarter hour of work it still has to do. Both binaries have
# to be in the revision-named root and both have to report the version that
# revision builds. Anything else is cold, which is the answer that cannot fail
# wrongly.
read_warm_state() {
    tool_reports_version "${tool_root}/bin/cargo-semver-checks" \
        "${SEMVER_CHECKS_VERSION}" semver-checks --version || return 0
    tool_reports_version "${tool_root}/bin/release-plz" \
        "${RELEASE_PLZ_VERSION}" --version || return 0
    warm_state="warm"
}

# Start the clock and the target reading this stage is measured against.
begin_measurement() {
    start_seconds="$(now_seconds)"
    target_start_kib="$(directory_kib "${target_root}")"
}

# What this stage cost, and whether that is more than it was allowed to.
#
# Reported before it is judged, because an operator reading a budget refusal
# needs the number that caused it.
measure_budget() {
    local stage="$1"
    local runtime_budget="$2"
    local target_budget="$3"
    local elapsed target_end_kib target_growth_kib
    elapsed="$(($(now_seconds) - start_seconds))"
    target_end_kib="$(directory_kib "${target_root}")"
    target_growth_kib="$((target_end_kib - target_start_kib))"
    if [ "${target_growth_kib}" -lt 0 ]; then
        target_growth_kib=0
    fi
    printf 'packaged workspace proof: stage=%s state=%s elapsed=%ss target_growth=%sKiB owned_temp_peak=%sKiB\n' \
        "${stage}" "${warm_state}" "${elapsed}" "${target_growth_kib}" "${temp_peak_kib}"
    test "${elapsed}" -le "${runtime_budget}" \
        || fail "the ${stage} stage took ${elapsed}s, over its ${runtime_budget}s budget."
    test "${target_growth_kib}" -le "${target_budget}" \
        || fail "the ${stage} stage grew the target root by ${target_growth_kib}KiB, over its ${target_budget}KiB budget."
    test "${temp_peak_kib}" -le "${OWNED_TEMP_BUDGET_KIB}" \
        || fail "the ${stage} stage held ${temp_peak_kib}KiB of staging, over its ${OWNED_TEMP_BUDGET_KIB}KiB budget."
}

# Which pair of numbers the release proof is held to.
measure_proof_budget() {
    case "${warm_state}" in
        warm)
            measure_budget verify \
                "${WARM_RUNTIME_BUDGET_SECONDS}" "${WARM_TARGET_BUDGET_KIB}"
            ;;
        *)
            measure_budget verify \
                "${COLD_RUNTIME_BUDGET_SECONDS}" "${COLD_TARGET_BUDGET_KIB}"
            ;;
    esac
}

# Everything both stages do before either does its own work: prove the machine,
# the target root and the release order, take the staging root this run owns,
# read the warm state, and start the clock.
#
# One function rather than a prologue each entry point repeats. A stage that
# omitted the warm reading would be judged against the other stage's pair of
# numbers and report a cost nobody measured, and the omission would look like
# four lines that were nearly the same as four other lines.
begin_stage() {
    preflight "$1"
    tool_root="${target_root}/${TOOL_ROOT_NAME}"
    readonly tool_root
    create_staging_root
    read_warm_state
    begin_measurement
}

# Build one pinned tool into the caller's target and stop.
#
# One tool per invocation because one tool is what a verification slice holds.
# Measured cold on an empty target: cargo-semver-checks 836s, release-plz 593s,
# 1,429s together against a 1,200-second slice. Split, each fits with room; the
# release proof that follows them measures the release rather than the
# toolchain.
#
# The installer arrives already chosen, because the entry point is where an
# unknown name has to be refused: a stage that decided the name here would first
# create a staging root, run both pinned binaries to read the warm state, and
# start the measurement for a request it was never going to accept.
run_tool_installation() {
    begin_stage "$1"
    "$2"
    measure_owned_temp
    measure_budget install \
        "${INSTALL_RUNTIME_BUDGET_SECONDS}" "${INSTALL_TARGET_BUDGET_KIB}"
}

# Stage the release, package all eight members, compile the archives, and run
# the product they ship.
run_packaged_workspace_proof() {
    begin_stage "$1"
    stage_isolated_source
    install_pinned_tools
    measure_owned_temp
    run_release_update
    read_staged_metadata
    package_archives
    measure_owned_temp
    generate_archive_workspace
    verify_packaged_graph
    run_packaged_snippet_journey
    measure_owned_temp
    measure_proof_budget
}

# The stage a caller asked for is its whole argument list, not its first word.
#
# Counting first is the point. A proof that dispatched on `$1` alone would read
# `--install-tools release-plz --and-skip-the-check` as the release-plz stage,
# build one tool, discard the rest of the sentence, and report success for a run
# nobody asked for; the caller would read that zero as an answer to the question
# it actually asked. The tool name is read in the same breath as the count, so
# the two accepted sentences are spelled out whole here: an unknown name refused
# further in would already have created a staging root and run both pinned
# binaries. Two exact lists after the required root select a tool stage, no
# selector selects the release proof, and everything else is refused before any
# state moves.
main() {
    case "$#" in
        0) fail "a repository-root argument is required." ;;
        *) ;;
    esac
    case "$#:${2:-}:${3:-}" in
        3:--install-tools:cargo-semver-checks) run_tool_installation "$1" install_semver_checks ;;
        3:--install-tools:release-plz) run_tool_installation "$1" install_release_plz ;;
        1::) run_packaged_workspace_proof "$1" ;;
        *)
            shift
            fail "unknown arguments [$*]; after its repository root this proof takes \
--install-tools cargo-semver-checks, --install-tools release-plz, or nothing."
            ;;
    esac
}

main "$@"
