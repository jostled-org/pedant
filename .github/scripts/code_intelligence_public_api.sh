#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# What every closed profile lints, documents, runs, and publishes.
#
# The compile section proves a profile builds the units it was named for. It
# cannot prove the profile runs a test, and it cannot prove a conditional item
# is conditional on the feature it claims — a `cfg` that gates on the wrong
# feature compiles cleanly in both directions.
#
# Each row below therefore does four things with the one profile it names. It
# lints every target, which for the reduced profiles no other job in this
# repository reaches. It documents the public API with missing-doc denial. It
# runs `pedant-snippet`'s one integration root and requires a passing count
# above zero, so a row cannot report as live having executed nothing. And it
# reads the generated documentation for the items the profile's features select
# and for the items they do not — the one reading in this repository that can
# tell a correct `cfg` from one that gates on a feature nobody selected.
# ---------------------------------------------------------------------------

# Where rustdoc leaves this crate's pages.
#
# Removed before every row: the directory is shared across profiles, and a page
# left by the previous row would be read as this row's public API.
readonly DOC_ROOT="${CARGO_TARGET_DIR:-target}/doc/pedant_snippet"

# The items every profile publishes, whatever it selected.
#
# Their absence is what makes the conditional rows below mean something: a row
# that read an empty directory would find no forbidden item either.
readonly ALWAYS_ITEMS=(
    struct.CodeIntelligenceIndex.html
    struct.CodeIntelligenceState.html
    enum.CodeIntelligenceError.html
)

# The items only a graph producer publishes.
readonly GRAPH_ITEMS=(
    struct.StructureInstance.html
    struct.RelationQuery.html
    struct.PathQuery.html
)

# Run one closed profile's whole liveness row.
#
# Usage: liveness_row <label>
#
# The cargo arguments and the conditional item set are both the shared table's.
# Written out here, they were the fourth copy of the feature selection and a
# second authority for which profiles publish the graph surface — and a row
# whose clippy line named one profile while its item list expected another
# passed every guard this file carries.
liveness_row() {
    local label="$1"
    code_intelligence_require_profile_args "${label}"
    LIVENESS_PROFILES="${LIVENESS_PROFILES}${label}
"
    local cargo_args=(${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"})

    local expected_items=()
    if code_intelligence_profile_states_graph "${label}"; then
        expected_items=("${GRAPH_ITEMS[@]}")
    fi

    printf '[code-intelligence-live] %s: %s\n' "${label}" "${cargo_args[*]-installed default}"
    check_command "${COMMAND_TAG}" "clippy-${label}" \
        cargo clippy --locked -p pedant-snippet ${cargo_args[@]+"${cargo_args[@]}"} \
        --all-targets -- -D warnings

    rm -rf -- "${DOC_ROOT}"
    check_command "${COMMAND_TAG}" "doc-${label}" env RUSTDOCFLAGS="${DOC_FLAGS}" \
        cargo doc --locked --no-deps -p pedant-snippet ${cargo_args[@]+"${cargo_args[@]}"}

    liveness_tests "${label}" ${cargo_args[@]+"${cargo_args[@]}"}
    liveness_items "${label}" ${expected_items[@]+"${expected_items[@]}"}
}

# Run one profile's integration root and require it to have executed something.
#
# libtest's own summary is the reading. A filtered-out run and a passing run
# both exit 0, so "0 passed" is exactly the state a row would otherwise report
# as live.
liveness_tests() {
    local label="$1"
    shift
    local passed=""
    cargo_capture "test-${label}" \
        cargo test --locked -p pedant-snippet "$@" --test interfaces || {
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        violation "${label} could not run its integration root"
        return
    }
    passed="$(passing_count "${CARGO_CAPTURE_OUTPUT}")"
    case "${passed}" in
        "" | 0)
            violation "${label} executed ${passed:-no} predicates; a live row runs at least one"
            ;;
        *) printf '[code-intelligence-live] %s: %s predicates passed\n' "${label}" "${passed}" ;;
    esac
}

# Hold one profile's generated documentation to the items its features select.
#
# The expected list is the whole conditional surface for that row. Everything in
# `GRAPH_ITEMS` that the row does not expect is forbidden, so a `cfg` that
# stopped gating fails here rather than publishing a type a build cannot use.
liveness_items() {
    local label="$1"
    shift
    local expected=" $* " item
    if [ ! -d "${DOC_ROOT}" ]; then
        violation "${label} generated no documentation, so its item reading is vacuous"
        return
    fi
    for item in "${ALWAYS_ITEMS[@]}" "$@"; do
        test -f "${DOC_ROOT}/${item}" \
            || violation "${label} publishes no ${item}; the profile did not take"
    done
    for item in "${GRAPH_ITEMS[@]}"; do
        case "${expected}" in
            *" ${item} "*) continue ;;
        esac
        test ! -f "${DOC_ROOT}/${item}" \
            || violation "${label} publishes ${item} without selecting a graph producer"
    done
}

if [ "${SECTION}" = "all" ] || [ "${SECTION}" = "liveness" ]; then

liveness_row snippet-no-features
liveness_row snippet-lang-rust
liveness_row snippet-lang-go
liveness_row snippet-lang-python
liveness_row snippet-lang-javascript
liveness_row snippet-lang-typescript
liveness_row snippet-lang-bash
liveness_row snippet-lang-kotlin
liveness_row snippet-graph-rust
liveness_row snippet-graph-go
liveness_row snippet-lang-cpp
liveness_row snippet-lang-cuda
liveness_row snippet-lang-hip
liveness_row snippet-lang-java
liveness_row snippet-lang-csharp
liveness_row snippet-graph-ecmascript
liveness_row snippet-graph-python
liveness_row snippet-graph-cpp
liveness_row snippet-graph-cuda
liveness_row snippet-graph-hip
liveness_row snippet-graph-java
liveness_row snippet-graph-kotlin
liveness_row snippet-graph-csharp
liveness_row snippet-graph-bash
liveness_row snippet-combined
liveness_row snippet-default
liveness_row snippet-all-features

code_intelligence_assert_every_profile_ran \
    "${LIVENESS_PROFILES}" "the code-intelligence liveness matrix"

fi

# ---------------------------------------------------------------------------
# What the five published crates document, and what their examples compile
# against.
#
# The liveness section above documents `pedant-snippet` alone. The navigation
# contract is spread over five crates — the wire vocabulary, the structure
# inventories, the resolution substrate, the graph, and the product — and a
# consumer reads one page set. `-D missing_docs` is what makes that page set
# complete, and it is denied here for every one of them under the profile that
# publishes the most surface, because an item behind a feature nothing selects is
# an item no doc build ever reads.
#
# The doctests are the other half. A page can document a method that no longer
# exists in the shape the page describes; an example that compiles cannot. They
# run under the same profile as the doc build, so an example naming a
# feature-gated type is compiled in the build that has it.
# ---------------------------------------------------------------------------

# One line per documented crate: `<package>|<profile arguments>`.
#
# `pedant-core` is documented without default features and with Go resolution:
# the judgment surface has its own doc job in the workspace matrix, and the
# navigation contract consumes the substrate half.
readonly DOC_PACKAGES="\
pedant-types|--all-features
pedant-core|--no-default-features --features go-resolution
pedant-graph|--features go
pedant-snippet|--all-features"

# The public navigation surface, as pages. Read on the `pedant-snippet` row,
# which is the crate that publishes all of it.
#
# Stated as a list rather than trusted to `missing_docs`: that lint fires on an
# item that is published and undocumented, and says nothing about an item that
# stopped being published at all. A type withdrawn from the public API is a
# breaking change a doc build reports as clean.
readonly PUBLIC_ITEMS=(
    struct.CodeIntelligenceIndex.html
    struct.CodeIntelligenceIndexer.html
    struct.CodeIntelligenceState.html
    struct.CodeIntelligenceLimits.html
    struct.RepositoryLimits.html
    struct.NavigationResponse.html
    struct.QueryFailure.html
    struct.PageCursor.html
    struct.StructureHandle.html
    struct.LiveCodeIntelligenceIndex.html
    struct.RootWatcher.html
    struct.RelationQuery.html
    struct.PathQuery.html
    struct.AnalysisQuery.html
    enum.CodeIntelligenceError.html
    enum.ErrorCode.html
    struct.LimitField.html
    enum.StructureCoverage.html
)

# The eight questions, as methods on the published state page.
#
# A page exists for a type whose methods were all removed, so the type list above
# is not the whole claim. These are the operations both transports call.
readonly PUBLIC_METHODS="\
list_projects
search_symbols
outline_file
read_structure
structure_at
query_relations
find_path
analyze_graph"

# Where rustdoc leaves the product's pages, and the page the methods are read
# from.
readonly PUBLIC_PAGE="${DOC_ROOT}/struct.CodeIntelligenceState.html"

# The package whose example count the floor below is about.
readonly PRODUCT_PACKAGE="pedant-snippet"

# How many examples the product compiled, once its row has read it.
#
# A scalar, because one row is the only reader. The table of one line per
# documented crate that this replaced accumulated four answers nothing asked
# for, and each of them was folded to zero on the way in — which is the reading
# `passing_count` refuses to make.
PRODUCT_EXAMPLES=""

# Document one crate under missing-doc denial and compile its examples.
#
# The product's pages are removed before every row, and the product is the last
# row, so the surface read below is the one this run generated rather than one a
# previous configuration left behind.
rustdoc_row() {
    local package="$1"
    shift
    printf '[code-intelligence-doc] %s: %s\n' "${package}" "$*"
    rm -rf -- "${DOC_ROOT}"
    check_command "${COMMAND_TAG}" "doc-${package}" env RUSTDOCFLAGS="${DOC_FLAGS}" \
        cargo doc --locked --no-deps -p "${package}" "$@"

    local passed=""
    cargo_capture "doctest-${package}" cargo test --locked --doc -p "${package}" "$@" || {
        printf '%s\n' "${CARGO_CAPTURE_OUTPUT}" >&2
        violation "${package} could not compile its examples"
        return
    }
    # `passing_count` returns nothing rather than zero on purpose: no caller may
    # report a run it never saw as a run of none. This row used to fold the two
    # together with `${passed:-0}`, so an unreadable libtest summary printed
    # "0 examples compiled" and passed for every crate but the product.
    passed="$(passing_count "${CARGO_CAPTURE_OUTPUT}")"
    if [ -z "${passed}" ]; then
        violation "${package}'s doctest run states no libtest summary; it was not read"
        return
    fi
    case "${package}" in
        "${PRODUCT_PACKAGE}") PRODUCT_EXAMPLES="${passed}" ;;
    esac
    printf '[code-intelligence-doc] %s: %s examples compiled\n' "${package}" "${passed}"
}

# The product publishes every public navigation page and every question.
assert_the_public_surface_is_published() {
    local item method
    if [ ! -d "${DOC_ROOT}" ]; then
        violation "the product generated no documentation, so its surface reading is vacuous"
        return
    fi
    for item in "${PUBLIC_ITEMS[@]}"; do
        test -f "${DOC_ROOT}/${item}" \
            || violation "the public API publishes no ${item}"
    done
    if [ ! -f "${PUBLIC_PAGE}" ]; then
        violation "the state page is absent, so no question can be read from it"
        return
    fi
    local page
    page="$(cat -- "${PUBLIC_PAGE}")"
    while IFS= read -r method; do
        [ -n "${method}" ] || continue
        case "${page}" in
            *"method.${method}"*) ;;
            *) violation "the state page documents no ${method} method" ;;
        esac
    done <<< "${PUBLIC_METHODS}"
}

# The product's own examples are compiled, and there is at least one.
#
# A crate with no example passes `cargo test --doc` in a tenth of a second, and
# the doctest row above it would then be a claim about a compiler that read
# nothing. The floor is stated for the product alone: the substrate crates
# document their own surfaces under their own jobs, and requiring an example of
# every one of them would be this check inventing a documentation policy for
# crates it is not about.
assert_the_product_states_examples() {
    case "${PRODUCT_EXAMPLES}" in
        "" | 0)
            violation "the product compiled ${PRODUCT_EXAMPLES:-no} examples; its public API states at least one"
            ;;
    esac
}

if [ "${SECTION}" = "all" ] || [ "${SECTION}" = "rustdoc" ]; then

while IFS= read -r documented; do
    [ -n "${documented}" ] || continue
    package="${documented%%|*}"
    profile="${documented#*|}"
    # Word splitting is the point: a profile is fixed, space-separated cargo
    # arguments, and none of them may contain a space.
    # shellcheck disable=SC2086
    rustdoc_row "${package}" ${profile}
done <<< "${DOC_PACKAGES}"

assert_the_public_surface_is_published
assert_the_product_states_examples

fi
