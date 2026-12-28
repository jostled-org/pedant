#!/usr/bin/env bash
# Every tool this proof shells out to, proved present before it starts.
#
# The interpreter is not on that list. A shell this script never invokes is a
# shell the list cannot claim to have checked, and a list holding a name nobody
# calls invites the next one to hold a name somebody does.
#
# The probe itself is the classifier's, and it leaves with the same 75 this
# file's own `unavailable` does. A private copy of the loop is a second owner of
# the answer "an absent tool is not this repository's fault".
require_proof_tools() {
    # The list is space-separated names, and splitting it is the point.
    # shellcheck disable=SC2086
    require_tools ${REQUIRED_TOOLS}
}

# Capture the one checkout this proof is allowed to read, and seal it.
#
# A scheduler or fixture may invoke this script from another directory. That
# working directory is not authority for the release under proof. The caller
# names the root; this function normalizes it and requires that exact directory,
# rather than a parent discovered from a nested path, to be Git's toplevel.
capture_repository_root() {
    local requested_root="${1:-}" git_root
    test -n "${requested_root}" \
        || fail "a repository-root argument is required."
    test -d "${requested_root}" \
        || fail "repository root must be an existing directory: ${requested_root}"
    repository_root="$(CDPATH='' cd -- "${requested_root}" && pwd -P)" \
        || fail "repository root could not be entered: ${requested_root}"
    git_root="$(git -C "${repository_root}" rev-parse --show-toplevel 2> /dev/null)" \
        || fail "repository root is not a Git working tree: ${repository_root}"
    git_root="$(CDPATH='' cd -- "${git_root}" && pwd -P)" \
        || fail "the Git toplevel could not be entered: ${git_root}"
    test "${repository_root}" = "${git_root}" \
        || fail "repository root ${repository_root} does not match its Git toplevel ${git_root}."
    readonly repository_root
    cd -- "${repository_root}"
}

# Capture the target root this proof inherits, and seal it.
#
# Every Cargo command below writes into it, including the two pinned tool
# builds, so a proof that chose its own would rebuild the world on every run
# and a proof that dropped it would scatter artifacts through the caller's
# tree. It is the caller's to choose and this run's to reuse unchanged.
capture_target_root() {
    target_root="${CARGO_TARGET_DIR:-}"
    readonly target_root
    test -n "${target_root}" \
        || fail "CARGO_TARGET_DIR must name one caller-owned target root."
    case "${target_root}" in
        /*) ;;
        *) fail "CARGO_TARGET_DIR must be absolute: ${target_root}" ;;
    esac
    test -d "${target_root}" \
        || fail "CARGO_TARGET_DIR must be an existing directory: ${target_root}"
    test -w "${target_root}" \
        || fail "CARGO_TARGET_DIR must be writable: ${target_root}"
    export CARGO_TARGET_DIR
}

# The release order, read from the file that owns it.
#
# release-plz publishes in this order and nothing else may restate it. The proof
# reads it for two things: the member inventory — which packages must have a
# manifest, an archive, and a workspace member — and one deterministic listing
# order, so the generated workspace, the patch table, and every refusal name the
# eight members the same way on every run. Packaging itself is a single
# workspace-wide invocation and needs no order at all.
#
# The matcher runs through `rg_status` and its answer is read from `RG_OUTPUT`,
# not from a process substitution. Fed from one of those, ripgrep's status is
# nobody's — the hazard this same file documents at `copy_untracked_files` — and
# a matcher that exited 2 produced "release-plz.toml names 0 packages rather
# than 8": a false statement about the tree, from a reader that never ran.
read_release_order() {
    local name read_status=0
    # `${1}` is ripgrep's own capture-group reference, so it stays unexpanded.
    # shellcheck disable=SC2016
    rg_status -N -o -r '${1}' '^name = "([^"]+)"$' -- release-plz.toml || read_status=$?
    case "${read_status}" in
        0) ;;
        1) fail "release-plz.toml names no package at all." ;;
        *) unavailable "release-plz.toml could not be read for its release order." ;;
    esac
    while IFS= read -r name; do
        test -n "${name}" || continue
        release_order+=("${name}")
    done <<< "${RG_OUTPUT}"
    test "${#release_order[@]}" -eq "${RELEASE_PACKAGE_COUNT}" \
        || fail "release-plz.toml names ${#release_order[@]} packages rather than ${RELEASE_PACKAGE_COUNT}."
    assert_release_order_matches_manifests
    assert_release_order_names_the_navigation_product
}

# The release publishes the product the journey installs.
#
# Asked here rather than where the journey needs it, because everything between
# the two costs a clone, two pinned tool builds, a release-plz run, and eight
# archives. A release order that lost this package has no journey to run, and
# the cheapest moment to say so is before any of that.
assert_release_order_names_the_navigation_product() {
    local name
    for name in "${release_order[@]}"; do
        case "${name}" in
            "${NAVIGATION_PACKAGE}") return 0 ;;
            *) ;;
        esac
    done
    fail "the release order does not publish the navigation product ${NAVIGATION_PACKAGE}."
}

# Every named package has the manifest it claims, before anything is staged.
#
# The search runs through `rg_status`, so "the manifest does not declare this
# package" and "the matcher failed" stay two answers. Collapsed into one, a
# reader that never ran would be reported as a manifest that names the wrong
# package, and the operator would go and read a file that is already correct.
assert_release_order_matches_manifests() {
    local name manifest read_status
    for name in "${release_order[@]}"; do
        manifest="${repository_root}/${name}/Cargo.toml"
        test -f "${manifest}" \
            || fail "the release order names ${name}, which has no manifest at ${manifest}."
        read_status=0
        rg_status -N -q "^name = \"${name}\"\$" -- "${manifest}" || read_status=$?
        case "${read_status}" in
            0) ;;
            1) fail "${manifest} does not declare package ${name}." ;;
            *) unavailable "${manifest} could not be read for its package name." ;;
        esac
    done
}

# Prove the machine, the target root, and the release order before this proof
# changes any state at all.
preflight() {
    require_proof_tools
    capture_repository_root "$1"
    capture_target_root
    read_release_order
}

# Release the clone, the archives, and the generated workspace.
#
# Only those. The registry cache, the target root, the pinned tool root inside
# it, and the caller's repository belong to somebody else or to the next run,
# and a proof that tidied them would cost its next caller a quarter of an hour.
cleanup() {
    if [ -n "${staging_root}" ] && [ -d "${staging_root}" ]; then
        rm -rf -- "${staging_root}"
    fi
}

# Leave with the signal's status, so the build lease or test process guard that
# started this proof kills and reaps the whole command group rather than
# waiting on a shell that swallowed its own interruption.
interrupted() {
    cleanup
    exit "$((128 + $1))"
}

trap 'cleanup' EXIT
trap 'interrupted 1' HUP
trap 'interrupted 2' INT
trap 'interrupted 15' TERM

# One staging root, and every temporary file this run makes inside it.
#
# Redirecting TMPDIR is the point: the classifier's captures, tar's scratch,
# and Cargo's own temporaries would otherwise outlive an interrupted run in a
# directory nobody here owns.
create_staging_root() {
    staging_root="$(mktemp -d "${TMPDIR:-/tmp}/${STAGING_PREFIX}.XXXXXX")" \
        || unavailable "no staging root could be created."
    # An inherited TMPDIR may end in a slash, and mktemp keeps whatever it was
    # given. Cargo reports normalized manifest paths, so the graph check below
    # would refuse every member over a doubled separator. A logical `cd`
    # collapses that without resolving symlinks, which Cargo does not resolve
    # either.
    staging_root="$(cd -- "${staging_root}" && pwd)" \
        || unavailable "the staging root could not be resolved."
    clone_root="${staging_root}/clone"
    archive_root="${staging_root}/archives"
    workspace_root="${staging_root}/archive-workspace"
    mkdir -p -- "${archive_root}" "${workspace_root}" \
        "${staging_root}/capture" "${staging_root}/tmp"
    export TMPDIR="${staging_root}/tmp"
}

# An isolated copy of the repository, parked at the plan's base commit.
clone_isolated_base() {
    test -n "${PLAN_BASE_SHA:-}" \
        || fail "PLAN_BASE_SHA must name the plan's base commit."
    git cat-file -e "${PLAN_BASE_SHA}^{commit}" \
        || fail "PLAN_BASE_SHA does not name a commit: ${PLAN_BASE_SHA}"
    git clone --no-hardlinks --quiet -- "${repository_root}" "${clone_root}" \
        || fail "the isolated clone could not be created."
    clone_branch="$(git -C "${clone_root}" symbolic-ref --quiet --short HEAD)" \
        || fail "the isolated clone has no branch to track."
    git -C "${clone_root}" checkout --quiet --detach "${PLAN_BASE_SHA}" \
        || fail "the isolated clone could not check out ${PLAN_BASE_SHA}."
}

# Replay the caller's whole working tree onto that base.
#
# `--binary` carries every tracked addition, edit, and deletion; the untracked
# copy carries what Git has not been told about yet. Together they are the tree
# finalization will publish, which is the only tree worth packaging.
overlay_working_tree() {
    local patch="${staging_root}/overlay.patch"
    git -C "${repository_root}" diff --binary "${PLAN_BASE_SHA}" > "${patch}" \
        || fail "the working-tree overlay could not be computed."
    if [ -s "${patch}" ]; then
        git -C "${clone_root}" apply --binary --whitespace=nowarn -- "${patch}" \
            || fail "the working-tree overlay could not be applied."
    fi
    copy_untracked_files
}

# Every untracked, unignored file, copied into the isolated tree.
#
# The listing is captured before anything reads it. Feeding the reader from a
# process substitution puts Git in a subshell whose exit status nothing observes,
# so a Git that died after emitting one path would leave one path, copy it, and
# report a proof over a tree it never assembled. An empty listing is an answer
# and not a failure: a repository may hold no untracked file at all.
copy_untracked_files() {
    local listing="${staging_root}/untracked.list"
    local relative
    git -C "${repository_root}" ls-files --others --exclude-standard -z > "${listing}" \
        || fail "the untracked files of ${repository_root} could not be listed."
    while IFS= read -r -d '' relative; do
        mkdir -p -- "${clone_root}/$(dirname -- "${relative}")" \
            || fail "the isolated directory for ${relative} could not be created."
        cp -p -- "${repository_root}/${relative}" "${clone_root}/${relative}" \
            || fail "the untracked file ${relative} could not be copied."
    done < "${listing}"
}

# One commit in the isolated clone, with a command-scoped identity.
#
# `-c` scopes the author and the committer to this one invocation, so the proof
# neither reads nor writes the operator's Git identity.
isolated_commit() {
    git -C "${clone_root}" \
        -c "user.name=${PROOF_IDENTITY_NAME}" \
        -c "user.email=${PROOF_IDENTITY_EMAIL}" \
        -c commit.gpgsign=false \
        commit --quiet --no-verify -m "$1" \
        || fail "the isolated commit failed: $1"
}

# The release as finalization will present it: one breaking commit on top of
# the plan's base, holding the complete final tree.
#
# The base is checked out detached so nothing can be mistaken for the clone's
# own history, and the clone's branch is then moved to the staged commit.
# release-plz takes the branch name from `@{upstream}`, checks that branch out,
# and compares what it holds with the registry. A staged commit on a branch of
# any other name would leave it reading the caller's last commit, and a working
# tree over a published one would look like nothing to release.
stage_isolated_source() {
    clone_isolated_base
    overlay_working_tree
    git -C "${clone_root}" add --all \
        || fail "the overlaid tree could not be staged."
    if git -C "${clone_root}" diff --cached --quiet; then
        fail "the working tree matches ${PLAN_BASE_SHA}; there is no release to prove."
    fi
    isolated_commit "${PROOF_COMMIT_SUBJECT}"
    git -C "${clone_root}" checkout --quiet -B "${clone_branch}" \
        || fail "the staged release could not be moved onto a branch."
    git -C "${clone_root}" branch --quiet \
        --set-upstream-to="origin/${clone_branch}" "${clone_branch}" \
        || fail "the staged branch could not track origin/${clone_branch}."
}
