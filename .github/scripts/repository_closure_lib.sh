#!/usr/bin/env bash
# Sourced by repository_check_lib.sh for Cargo dependency checks.

# The capture format every closure row is read through.
#
# `{p}` is `<name> v<version> [(source)]` and `{f}` is the comma-separated
# resolved feature list, so one line answers both halves a closure row asks:
# which packages cargo would build, and with which features. A tree rendered
# with `--edges features` cannot answer the second half for a root package,
# because a `feature "…"` node is a property of one parent edge and a root has
# no parent.
CLOSURE_CAPTURE_FORMAT='{p}|{f}'

# The edges every closure row reads.
#
# Cargo's own default kinds, named so the choice is visible: dev edges stay out,
# and build and proc-macro edges stay in. A `[build-dependencies]` on a grammar
# links it just as surely as a normal one, and `-e normal` alone dropped a fifth
# of the graph. Three closure checks had stated the constant and a paraphrase of
# that reasoning each, beside the capture format they already read from here.
#
# Not `readonly`: this file is sourced by checks that may declare their own
# copy while they are being brought over, and a sealed name would abort the
# source rather than the row.
#
# Read by the closure checks that source this file.
# shellcheck disable=SC2034
CLOSURE_EDGE_KINDS='normal,build'

# Print one capture's resolved packages as `<name> <features>`, one per line.
#
# Cargo prints `(*)` on an already-expanded subtree and repeats a package once
# per path that reaches it, so the listing is deduplicated here. A package that
# resolved to two feature sets keeps both lines, which is the honest rendering:
# a forbid check must see every set cargo would build.
closure_resolved_packages() {
    local line package features
    while IFS= read -r line; do
        [ -n "${line}" ] || continue
        package="${line%%|*}"
        features="${line#*|}"
        package="${package%% v*}"
        features="${features% (\*)}"
        printf '%s %s\n' "${package}" "${features}"
    done <<<"$1" | sort -u
}

# Whether one capture holds a package at all.
#
# The name is matched up to the separating space, so `pedant` cannot answer a
# claim about `pedant-core`.
capture_has_package() {
    local capture="$1" package="$2" line
    while IFS= read -r line; do
        case "${line}" in
            "${package} "*) return 0 ;;
        esac
    done <<<"${capture}"
    return 1
}

# Whether one capture holds a package whose name starts with a prefix.
capture_has_prefix() {
    local capture="$1" prefix="$2" line
    while IFS= read -r line; do
        case "${line}" in
            "${prefix}"*) return 0 ;;
        esac
    done <<<"${capture}"
    return 1
}

# Whether a capture resolved `<package>` with `<feature>` enabled.
#
# The feature list is comma-separated, so the needle is matched against a list
# padded on both ends: a bare substring test would let `ts-gopher` satisfy a
# claim about `ts-go`.
capture_has_feature() {
    local capture="$1" package="$2" feature="$3" line features
    while IFS= read -r line; do
        [[ "${line}" == "${package} "* ]] || continue
        features=",${line#"${package}" },"
        [[ "${features}" == *",${feature},"* ]] && return 0
    done <<<"${capture}"
    return 1
}

# One comma-separated feature list, ordered so two spellings of one set compare
# equal. An empty list orders to the empty string.
sorted_feature_list() {
    local feature ordered=""
    while IFS= read -r feature; do
        [ -n "${feature}" ] || continue
        ordered="${ordered}${feature},"
    done <<<"$(printf '%s\n' "${1//,/$'\n'}" | sort)"
    printf '%s' "${ordered}"
}

# Whether every occurrence of a package resolved exactly the named feature set.
#
# A forbid list of feature names says nothing about the name nobody thought to
# forbid. Where a row's claim is "this package carries these features and no
# other", the whole set is the claim, so the whole set is compared.
#
# A capture holding the package nowhere matches nothing, and a loop that matched
# nothing used to return 0 — so the row passed having compared no feature set at
# all. The occurrences are counted and none is a refusal.
capture_features_are_exactly() {
    local capture="$1" package="$2" expected line matched=0
    expected="$(sorted_feature_list "$3")"
    while IFS= read -r line; do
        case "${line}" in
            "${package} "*)
                matched=$((matched + 1))
                [ "$(sorted_feature_list "${line#"${package}" }")" = "${expected}" ] || return 1
                ;;
        esac
    done <<<"${capture}"
    [ "${matched}" -ne 0 ]
}

# Run one dependency-closure configuration against its specifications.
#
# Usage: check_tree_closure <label> <cargo tree args ...> -- <specification ...>
#
# Cargo arguments come first and end at a literal `--`; the caller states the
# roots, the feature selection, and the edge kinds, and this function states the
# capture shape and `--locked`. Each remaining argument is one specification:
#
#   member:<package>            — a workspace member this row may reach
#   require:<package>           — a sentinel package the capture must hold
#   direct:<package>            — a sentinel the capture must hold AND that the
#                                 root must declare directly, read from a second
#                                 `--depth 1` capture. Transitive satisfaction
#                                 would let a manifest and the documented shape
#                                 disagree, as it did while `pedant-snippet`
#                                 claimed a `pedant-types` edge it reached only
#                                 through `pedant-syntax`.
#   feature:<package>/<name>    — a sentinel feature the capture must resolve
#   absent:<package>            — a package the capture must not hold
#   no-feature:<pkg>/<name>     — a feature the capture must not resolve
#   no-prefix:<prefix>          — no package may have a name starting with it
#   only-features:<pkg>/<list>  — that package resolves exactly this comma-
#                                 separated set, everywhere it appears. An empty
#                                 list means it resolves no feature at all.
#
# Each unlisted workspace member is forbidden. Require a sentinel before
# checking exclusions so an incomplete capture cannot silently pass.
check_tree_closure() {
    local label="$1"
    shift
    local args=()
    while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
        args+=("$1")
        shift
    done
    if [ "${1:-}" != "--" ]; then
        echo "error: ${label} states no '--' between its cargo arguments and its specifications" >&2
        exit 1
    fi
    shift

    local spec admitted=() wants_direct=0
    for spec in "$@"; do
        case "${spec%%:*}" in
            member) admitted+=("${spec#*:}") ;;
            direct) wants_direct=1 ;;
        esac
    done

    load_workspace_metadata
    local members forbidden
    members="$(workspace_members_excluding)"
    # An empty inventory would misreport each admitted member as unknown.
    if [ "$(count_nonempty_lines "${members}")" -eq 0 ]; then
        echo "error: ${label} read no workspace member at all; the member list could not be taken" >&2
        exit 1
    fi
    forbidden="$(workspace_members_excluding ${admitted[@]+"${admitted[@]}"})"

    printf '[closure] %s: cargo tree %s\n' "${label}" "${args[*]}"
    local capture direct_capture=""
    cargo_capture "closure_${label}" cargo tree --locked --color never "${args[@]}" \
        --prefix none --format "${CLOSURE_CAPTURE_FORMAT}" || {
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        violation "${label} could not capture its dependency tree"
        return
    }
    capture="$(closure_resolved_packages "${CARGO_CAPTURE_OUTPUT}")"
    if [ "${wants_direct}" -eq 1 ]; then
        cargo_capture "closure_${label}_direct" cargo tree --locked --color never "${args[@]}" \
            --depth 1 --prefix none --format "${CLOSURE_CAPTURE_FORMAT}" || {
            printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
            violation "${label} could not capture its direct dependencies"
            return
        }
        direct_capture="$(closure_resolved_packages "${CARGO_CAPTURE_OUTPUT}")"
    fi

    check_closure_requirements "${label}" "${capture}" "${direct_capture}" "${members}" "$@"
    check_closure_exclusions "${label}" "${capture}" "${forbidden}" "$@"
}

check_closure_requirements() {
    local label="$1" capture="$2" direct_capture="$3" members="$4"
    shift 4
    local spec kind value package feature sentinels=0
    for spec in "$@"; do
        kind="${spec%%:*}"
        value="${spec#*:}"
        package="${value%%/*}"
        feature="${value#*/}"
        case "${kind}" in
            member)
                contains_line "${members}" "${value}" || {
                    echo "error: ${label} admits '${value}', which is not a workspace member" >&2
                    exit 1
                }
                ;;
            require)
                sentinels=$((sentinels + 1))
                capture_has_package "${capture}" "${value}" \
                    || violation "${label} omits sentinel package ${value}; the capture is not the tree it is read as"
                ;;
            direct)
                sentinels=$((sentinels + 1))
                capture_has_package "${capture}" "${value}" \
                    || violation "${label} omits sentinel package ${value}; the capture is not the tree it is read as"
                capture_has_package "${direct_capture}" "${value}" \
                    || violation "${label} must declare a direct dependency on ${value}"
                ;;
            feature)
                sentinels=$((sentinels + 1))
                capture_has_feature "${capture}" "${package}" "${feature}" \
                    || violation "${label} omits sentinel feature ${package}/${feature}; the selection did not take"
                ;;
            absent | no-feature | no-prefix | only-features) ;;
            *)
                echo "error: ${label} states an unknown specification '${spec}'" >&2
                exit 1
                ;;
        esac
    done

    if [ "${sentinels}" -eq 0 ]; then
        echo "error: ${label} states no sentinel, so its forbid checks read an unproven capture" >&2
        exit 1
    fi

}

check_closure_exclusions() {
    local label="$1" capture="$2" forbidden="$3"
    shift 3
    local spec kind value package feature forbidden_count member
    for spec in "$@"; do
        kind="${spec%%:*}"
        value="${spec#*:}"
        package="${value%%/*}"
        feature="${value#*/}"
        case "${kind}" in
            absent)
                ! capture_has_package "${capture}" "${value}" \
                    || violation "${label} reaches forbidden package ${value}"
                ;;
            no-feature)
                ! capture_has_feature "${capture}" "${package}" "${feature}" \
                    || violation "${label} enables forbidden feature ${package}/${feature}"
                ;;
            no-prefix)
                ! capture_has_prefix "${capture}" "${value}" \
                    || violation "${label} reaches a package named ${value}*"
                ;;
            only-features)
                check_closure_feature_set "${label}" "${capture}" "${package}" "${feature}"
                ;;
        esac
    done

    forbidden_count="$(count_nonempty_lines "${forbidden}")"
    if [ "${forbidden_count}" -eq 0 ]; then
        violation "${label} forbids no workspace member; the member list constrains nothing"
    fi
    while IFS= read -r member; do
        [ -n "${member}" ] || continue
        if capture_has_package "${capture}" "${member}"; then
            violation "${label} reaches workspace member ${member}"
        fi
    done <<<"${forbidden}"
}

check_closure_feature_set() {
    local label="$1" capture="$2" package="$3" feature="$4"
    if ! capture_has_package "${capture}" "${package}"; then
        violation "${label} states only-features for ${package}, which the capture does not hold"
        return
    fi
    capture_features_are_exactly "${capture}" "${package}" "${feature}" || violation "${label} resolves ${package} with features other than '${feature}'"
}
