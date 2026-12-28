#!/usr/bin/env bash
#
# Compile every feature configuration the code-intelligence product claims to
# support, and prove each one compiled the units it was named for.
#
# The closure check reads what cargo would *resolve*. This one reads what cargo
# actually *compiled*, and the two are not the same reading: a feature that
# resolves a package and never builds a unit of it, or a `cfg` that quietly
# stopped gating on its own feature, is invisible to a resolve graph. Both
# failures read as a passing matrix, and both are the reason each row below is
# checked from the compiler's own artifact stream rather than from a manifest.
#
# So each row states three things: the packages its compile must reach, the
# workspace members it admits, and the third-party packages it must not build.
# Everything else in the workspace is derived and forbidden, so a crate is
# closed to every row the day it joins. A row that compiled nothing at all fails
# before any list is read, because a build that selected no unit and a build
# that selected the wrong ones print the same clean status.
#
# The rows cover no features, each grammar, each graph producer, the combined
# selection, the installed default, and everything at once.
# The reduced profiles are default-off, so no
# other job in this repository lints or documents them — the liveness section
# below is where that gap is closed, over the whole target set rather than the
# library alone.
#
# Every cargo command runs through `cargo_capture`, so a registry outage or a
# full disk leaves with 75 and the caller retries rather than reading the
# machine as drift.
#
# The identity section below answers the other question a feature matrix owes:
# whether the profile a build compiled is part of what its index claims. Each
# closed row indexes an empty repository through the one exact public predicate
# and hands back its enabled-language and graph-coverage vectors beside the
# revision they produced. Profiles that state the same vector must agree, and
# profiles that state different ones must not — a build that dropped either
# vector from its claim collapses rows that have to differ.
#
# The liveness section answers the third question, which the other two leave
# open. A profile that compiles and states an identity has still not been shown
# to *run* anything, and a conditional public item has still not been shown to
# be conditional: `cargo check` accepts a `cfg` that gates on the wrong feature,
# and an identity receipt is one predicate's output. Each closed row therefore
# lints its whole target set, documents its public API with missing-doc denial,
# runs the crate's one integration root and requires a non-zero passing count,
# and reads the generated documentation for the exact items its features select
# and the exact items they do not.
#
# The rustdoc section answers the fourth, which is not about this crate alone.
# The navigation contract is published from five crates, and a consumer reads one
# page set: each is documented under missing-doc denial in the profile that
# publishes the most surface, each compiles its own examples, the product's
# public pages and its eight questions are read back out of the generated
# documentation, and the product is required to state at least one example — a
# doctest job over a crate with no examples is a compiler that read nothing.
#
# Which features each profile selects is stated once, in
# `code_intelligence_profiles.sh`, and every section here reads it. Four
# authorities used to spell those selections — the compile arguments, the
# identity tokens, the liveness arguments, and the dependency closure's rows —
# and nothing checked they agreed, so a row whose compile line said `graph-go`
# while its liveness line said `graph-rust` passed every guard this file carries
# and the two sections tested different profiles under one name.
#
# Usage: check_code_intelligence_configurations.sh [all|compile|identity|liveness|rustdoc|list]
#
# `all` runs the four sections, which is what a caller that names nothing is
# asking for; each section name runs that one, so a claim about compiling is not
# paid for twice when the claim under test is about identity. `list` prints the
# shared profile table and runs nothing.
#
# Runs beneath the caller's build lease and inherited `CARGO_TARGET_DIR`, opens
# no temporary root beyond one receipt file the identity section removes on the
# way out however it leaves, and reaches no network beyond what the lockfile
# already pins. Exit 0 clean, exit 1 on
# violation, exit 64 on a usage error, 75 when the machine cannot answer.

set -euo pipefail

# `CDPATH` is cleared inside the substitution: `dirname` yields a bare relative
# path for a script invoked by a relative path, `cd` then consults `CDPATH`, and
# a match there both enters the wrong directory and prints it — leaving
# `script_dir` a two-line value naming a tree this repository does not own.
#
# Emptiness alone cannot catch a `dirname` that failed: `cd -- ""` succeeds and
# stays put, so `script_dir` comes back non-empty and names whatever directory
# the caller stood in. The library this script is about to source is what says
# the resolution landed beside the script, and an unreadable library is an
# unavailable machine rather than the drift this check is named for.
script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || script_dir=""
if [ -z "${script_dir}" ] || [ ! -r "${script_dir}/repository_check_lib.sh" ]; then
    echo "error: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
    exit 75
fi
# shellcheck source-path=SCRIPTDIR
# shellcheck source=repository_check_lib.sh
. "${script_dir}/repository_check_lib.sh" || exit 75
# The one table stating which features each named profile selects. Every section
# below reads it, so the compile arguments, the identity token, and the liveness
# arguments of one row cannot name three different profiles.
# shellcheck source-path=SCRIPTDIR
# shellcheck source=code_intelligence_profiles.sh
. "${script_dir}/code_intelligence_profiles.sh" || exit 75

cd_repo_root
# `rg` is named beside cargo because every cargo command here reaches it:
# `cargo_capture` classifies its capture with `rg_status_over`, and an absent
# `rg` returns 127, which the classifier folds to an unavailable machine. A
# genuine compile failure or a real profile drift would then be reported as a
# machine to retry on, and the caller would retry forever without ever being
# told which tool is missing.
#
# `sort` and `tail` are named for the same reason `sed` is: `compiled_packages`
# ends in `sort -u` and `passing_count` ends in `tail -n 1`, so an absent one
# leaves a row reading an empty package list or an empty passing count rather
# than an unreadable machine.
#
# `env` and `cat` are named under the same rule and were the two this list left
# out: every documentation row runs its build through `env`, and both the public
# page and the identity receipt are read with `cat`.
require_tools cargo jq rg mktemp sed sort tail env cat

# Which section to run, and how many arguments name one.
#
# `all` runs the four; each section name runs that one, so a claim about
# compiling is not paid for twice when the claim under test is about identity;
# `list` prints the shared profile table and runs nothing. A trailing argument
# is refused rather than dropped, because a caller that wrote two of them meant
# something this script cannot do and would otherwise get the first one silently.
SECTION="${1:-all}"
if [ "$#" -gt 1 ]; then
    echo "error: name at most one section; got $# arguments" >&2
    echo "usage: ${BASH_SOURCE[0]} [all|compile|identity|liveness|rustdoc|list]" >&2
    exit 64
fi
case "${SECTION}" in
    all | compile | identity | liveness | rustdoc) ;;
    list)
        code_intelligence_profiles
        exit 0
        ;;
    *)
        echo "usage: ${BASH_SOURCE[0]} [all|compile|identity|liveness|rustdoc|list]" >&2
        exit 64
        ;;
esac

# The package every row compiles a profile of.
readonly ROOT=(--locked -p pedant-snippet)

# The workspace members a profile may compile. Everything else in the workspace
# is derived and forbidden, so a crate is closed to every row the day it joins.
#
# A hand-written forbid list is the wrong shape for the same reason
# `workspace_members_excluding` gives: it goes stale the day a member joins, and
# the new member's edge then reads as clean. The two lists that used to be
# written out here — the applications and the resolution pair — are exactly what
# "not admitted" now means.
readonly SYNTAX_MEMBERS="pedant-snippet pedant-syntax pedant-types"
readonly GRAPH_MEMBERS="${SYNTAX_MEMBERS} pedant-core pedant-graph"

# Every label each section entered, one per line.
#
# Recorded as each row runs, and read at that section's own foot. The rows are
# written out one per label — which is what the row table models and mutates —
# so nothing in this file could see another profile added to the shared
# table: it would be compiled by no row, given no identity, run by no liveness
# row, and reported by nothing. A list of the rows this file ought to state
# would be the second authority the shared table exists to remove; these are a
# reading of what happened.
COMPILE_PROFILES=""
IDENTITY_PROFILES=""
LIVENESS_PROFILES=""

# Deny a missing doc and every rustdoc warning, a link that does not resolve
# included, on the documentation rows nothing else reaches, as CI's own doc
# steps do.
#
# The broken link is a profile claim rather than a style one. An intra-doc link to a
# conditional item resolves in the build that selects it and silently does not
# in the build that does not, so a page documenting a reduced profile would ship
# describing a method that profile cannot call.
readonly DOC_FLAGS="-D missing_docs -D warnings"

# The package names one artifact stream reports, one per line.
#
# Cargo's package ids come in two spellings: `<source>#<name>@<version>` and,
# when the name repeats the last path segment, `<source>/<name>#<version>`. Both
# are reduced here, so a row's claim is about package names rather than about
# whichever spelling cargo chose.
#
# `fromjson?` drops the lines that are not JSON at all. The capture is cargo's
# combined output, and the progress lines on stderr are part of it.
compiled_packages() {
    jq -R -r '
        fromjson?
        | select(.reason == "compiler-artifact")
        | .package_id
        | split("#") as $parts
        | ($parts[-1]) as $tail
        | if ($tail | test("@"))
          then ($tail | split("@")[0])
          else ($parts[0] | split("/")[-1])
          end
    ' <<< "$1" | sort -u
}

# Compile one profile and hold its artifact stream to its three lists.
#
# Usage: check_profile <label> <required> <admitted members> <forbidden>
#
# All three lists are space-separated names, and the cargo arguments are the
# shared table's: the label is the whole feature selection.
#
# The required list runs first: a forbid over a stream that came back short
# passes the same silent way an empty one would, so a row that requires nothing
# is refused outright.
#
# The forbid half is two sets. `forbidden` names the packages no workspace
# member list can derive — the grammars and the parser runtime. Every workspace
# member the row does not admit is derived from `cargo metadata`, so a crate
# joining the workspace is closed to every row without a line being typed.
check_profile() {
    local label="$1" required="$2" admitted_members="$3" forbidden="$4"

    if [ -z "${required}" ]; then
        echo "error: ${label} requires no package, so its forbids read an unproven stream" >&2
        exit 1
    fi

    code_intelligence_require_profile_args "${label}"
    COMPILE_PROFILES="${COMPILE_PROFILES}${label}
"

    # Loaded in this shell rather than inside the substitution below, because
    # `cargo_record` leaves the whole process with 75 for an unavailable machine
    # and a subshell would leave with it instead.
    load_workspace_metadata
    local derived
    # The admitted member list is space-separated names, and splitting it is the point.
    # shellcheck disable=SC2086
    derived="$(workspace_members_excluding ${admitted_members})"
    # A row that forbids nothing states only what it built, never what it may
    # not build, and that is the half of a profile claim nothing else in this
    # repository makes — it would still print "N packages compiled" and pass.
    # The derived set is where that refusal lives now, because it is the half
    # that is always there: the two widest rows compile every grammar and so
    # name no third-party forbid at all, while every row has a member it may not
    # compile.
    if [ "$(count_nonempty_lines "${derived}")" -eq 0 ]; then
        echo "error: ${label} admits every workspace member, so it forbids none" >&2
        exit 1
    fi

    printf '[code-intelligence-config] %s: cargo check %s\n' \
        "${label}" "${CODE_INTELLIGENCE_ARGS[*]-installed default}"
    cargo_capture "${label}" cargo check "${ROOT[@]}" \
        ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} \
        --message-format json || {
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        violation "${label} did not compile"
        return
    }

    local compiled name count
    compiled="$(compiled_packages "${CARGO_CAPTURE_OUTPUT}")"
    count="$(count_nonempty_lines "${compiled}")"
    if [ "${count}" -eq 0 ]; then
        violation "${label} compiled no unit at all; the row would pass having built nothing"
        return
    fi

    for name in ${required}; do
        contains_line "${compiled}" "${name}" \
            || violation "${label} compiled no ${name}; the profile did not take"
    done
    for name in ${forbidden}; do
        contains_line "${compiled}" "${name}" \
            && violation "${label} compiled forbidden package ${name}"
    done
    while IFS= read -r name; do
        [ -n "${name}" ] || continue
        contains_line "${compiled}" "${name}" \
            && violation "${label} compiled workspace member ${name}, which it does not admit"
    done <<< "${derived}"
    printf '[code-intelligence-config] %s: %s packages compiled\n' "${label}" "${count}"
}

# How many predicates one libtest capture reported passing, or nothing.
#
# libtest's own summary is the reading, and the last summary is the one that
# counts: a capture holding several roots ends with the total the caller asked
# for. The empty answer is left empty rather than folded to zero, because both
# callers refuse the two the same way and neither may report a run it never saw
# as a run of none.
#
# One reader, because two copies of this line are two ways to disagree about
# what "the crate ran something" means.
passing_count() {
    printf '%s' "$1" | sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' | tail -n 1
}

# Print the package-name complement for one row's linked grammars.
grammar_complement() {
    code_intelligence_no_other_grammar "" "$@"
    printf '%s' "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[*]}"
}

# The tag this matrix prefixes its command lines with.
#
# `check_command` is `repository_check_lib.sh`'s: it was byte-identical here and
# in the Go matrix apart from this prefix, so the prefix is what each caller
# states and the rest has one owner.
readonly COMMAND_TAG="[code-intelligence-config]"

# ---------------------------------------------------------------------------
# No feature at all: the library, the transports, and the runtime the index is
# built on — and neither a parser nor a resolver.
# ---------------------------------------------------------------------------

if [ "${SECTION}" = "all" ] || [ "${SECTION}" = "compile" ]; then

check_profile snippet-no-features \
    "pedant-snippet pedant-syntax pedant-types notify ignore sha2" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement)"

# ---------------------------------------------------------------------------
# One language at a time: that grammar compiles, and no other does.
#
# Rust is the odd row again. Its backend is `syn`, so a Rust-only build compiles
# no grammar unit at all.
# ---------------------------------------------------------------------------

check_profile snippet-lang-rust \
    "pedant-snippet pedant-syntax syn" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement)"

check_profile snippet-lang-go \
    "pedant-snippet pedant-syntax tree-sitter tree-sitter-go" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement tree-sitter-go)"

check_profile snippet-lang-python \
    "pedant-snippet pedant-syntax tree-sitter tree-sitter-python" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement tree-sitter-python)"

check_profile snippet-lang-javascript \
    "pedant-snippet pedant-syntax tree-sitter tree-sitter-javascript" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement tree-sitter-javascript)"

check_profile snippet-lang-typescript \
    "pedant-snippet pedant-syntax tree-sitter tree-sitter-typescript" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement tree-sitter-typescript)"

check_profile snippet-lang-bash \
    "pedant-snippet pedant-syntax tree-sitter tree-sitter-bash" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement tree-sitter-bash)"

check_profile snippet-lang-kotlin \
    "pedant-snippet pedant-syntax tree-sitter tree-sitter-kotlin-codanna" \
    "${SYNTAX_MEMBERS}" \
    "$(grammar_complement tree-sitter-kotlin-codanna)"

# ---------------------------------------------------------------------------
# Resolved languages: the substrate and the projector compile, and the judgment
# surface above them never does.
# ---------------------------------------------------------------------------

check_profile snippet-graph-rust \
    "pedant-snippet pedant-syntax pedant-core pedant-graph syn" \
    "${GRAPH_MEMBERS}" \
    "$(grammar_complement)"

check_profile snippet-graph-go \
    "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter-go" \
    "${GRAPH_MEMBERS}" \
    "$(grammar_complement tree-sitter-go)"

# ---------------------------------------------------------------------------
# Combined, installed, and everything at once.
#
# Cargo unifies features across a build, so the rows above compiling separately
# says nothing about the units a consumer of several gets.
# ---------------------------------------------------------------------------

check_profile snippet-lang-cpp "pedant-snippet pedant-syntax tree-sitter tree-sitter-cpp" "${SYNTAX_MEMBERS}" "$(grammar_complement tree-sitter-cpp)"
check_profile snippet-lang-cuda "pedant-snippet pedant-syntax tree-sitter tree-sitter-cuda" "${SYNTAX_MEMBERS}" "$(grammar_complement tree-sitter-cuda)"
check_profile snippet-lang-hip "pedant-snippet pedant-syntax tree-sitter tree-sitter-cuda" "${SYNTAX_MEMBERS}" "$(grammar_complement tree-sitter-cuda)"
check_profile snippet-lang-java "pedant-snippet pedant-syntax tree-sitter tree-sitter-java" "${SYNTAX_MEMBERS}" "$(grammar_complement tree-sitter-java)"
check_profile snippet-lang-csharp "pedant-snippet pedant-syntax tree-sitter tree-sitter-c-sharp" "${SYNTAX_MEMBERS}" "$(grammar_complement tree-sitter-c-sharp)"
check_profile snippet-graph-ecmascript "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-javascript tree-sitter-typescript" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-javascript tree-sitter-typescript)"
check_profile snippet-graph-python "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-python" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-python)"
check_profile snippet-graph-cpp "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-cpp" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-cpp)"
check_profile snippet-graph-cuda "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-cpp tree-sitter-cuda" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-cpp tree-sitter-cuda)"
check_profile snippet-graph-hip "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-cpp tree-sitter-cuda" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-cpp tree-sitter-cuda)"
check_profile snippet-graph-java "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-java" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-java)"
check_profile snippet-graph-kotlin "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-kotlin-codanna" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-kotlin-codanna)"
check_profile snippet-graph-csharp "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-c-sharp" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-c-sharp)"
check_profile snippet-graph-bash "pedant-snippet pedant-syntax pedant-core pedant-graph tree-sitter tree-sitter-bash" "${GRAPH_MEMBERS}" "$(grammar_complement tree-sitter-bash)"
check_profile snippet-combined \
    "pedant-snippet pedant-core pedant-graph tree-sitter-go tree-sitter-typescript syn" \
    "${GRAPH_MEMBERS}" \
    "$(grammar_complement tree-sitter-go tree-sitter-typescript)"

check_profile snippet-default \
    "pedant-snippet pedant-core pedant-graph syn tree-sitter tree-sitter-go tree-sitter-python tree-sitter-javascript tree-sitter-typescript tree-sitter-bash tree-sitter-kotlin-codanna tree-sitter-cpp tree-sitter-cuda tree-sitter-java tree-sitter-c-sharp" \
    "${GRAPH_MEMBERS}" \
    "$(grammar_complement "${SNIPPET_GRAMMARS[@]}")"

check_profile snippet-all-features \
    "pedant-snippet pedant-core pedant-graph syn tree-sitter tree-sitter-go tree-sitter-python tree-sitter-javascript tree-sitter-typescript tree-sitter-bash tree-sitter-kotlin-codanna tree-sitter-cpp tree-sitter-cuda tree-sitter-java tree-sitter-c-sharp" \
    "${GRAPH_MEMBERS}" \
    "$(grammar_complement "${SNIPPET_GRAMMARS[@]}")"

code_intelligence_assert_every_profile_ran \
    "${COMPILE_PROFILES}" "the code-intelligence compile matrix"

# The lint and documentation commands this section used to run are gone. Every
# one of them was a strict subset of a liveness row over the same profile:
# `clippy --no-default-features` is contained in the `--all-targets` form that
# row issues, and the no-features doc command was byte-identical to the one it
# issues. Two invocations of the same claim in one job is one budget spent
# twice, and the weaker of the two is the one that would have gone stale.

fi

# shellcheck source-path=SCRIPTDIR
# shellcheck source=code_intelligence_identity.sh
. "${script_dir}/code_intelligence_identity.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=code_intelligence_public_api.sh
. "${script_dir}/code_intelligence_public_api.sh"

assert_no_violations "the code-intelligence configuration matrix drifted."

echo "code intelligence configuration matrix check: clean"
