#!/usr/bin/env bash
#
# Prove the Go feature graph is closed in both directions.
#
# Two claims, and neither one implies the other:
#
#   * A build that selects no Go feature links no Go grammar. `pedant-core`'s
#     `go-resolution` and `pedant-graph`'s `go` are default-off, and a
#     `default-features = true` slip on one manifest edge would put
#     `tree-sitter-go` into every consumer of the analysis engine with nothing
#     else turning red.
#   * A build that selects one links the Go grammar and nothing else. The Go
#     surface is a parser and a resolver; it must not drag in the judgment
#     surface, the semantic tier, rust-analyzer, the CLI, the MCP server, or
#     the process guard.
#
# `check_tree_closure` in `repository_check_lib.sh` owns the capture, the
# specification vocabulary, the derived forbid set, and the non-vacuity
# refusals, because the syntax, graph, and resolution closure checks prove the
# same shape of claim about their own subjects. This file states the rows.
#
# Reads the workspace and writes no file. Exit 0 clean, exit 1 on violation.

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
# unavailable machine rather than the drift this check is named for — so it
# leaves with 75 and the caller retries, instead of the 1 an unguarded `set -e`
# would report as the Go closure drifting.
script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || script_dir=""
if [ -z "${script_dir}" ] || [ ! -r "${script_dir}/repository_check_lib.sh" ]; then
    echo "error: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
    exit 75
fi
# shellcheck source-path=SCRIPTDIR
# shellcheck source=repository_check_lib.sh
. "${script_dir}/repository_check_lib.sh" || exit 75

cd_repo_root
require_tools cargo jq rg

# The edge kinds every row reads are `CLOSURE_EDGE_KINDS`, which
# `repository_check_lib.sh` owns beside the capture format for the same readers.
# A `[build-dependencies]` on the Go grammar links it just as surely as a normal
# one, and three closure checks had each stated that constant and a paraphrase
# of its reasoning.

# ---------------------------------------------------------------------------
# Default-off: no Go grammar reaches a build that asked for none.
# ---------------------------------------------------------------------------

check_tree_closure "go core-default" \
    -p pedant-core -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types \
    require:pedant-core require:pedant-types require:syn \
    feature:pedant-core/checks \
    no-feature:pedant-core/go-resolution \
    absent:pedant-syntax absent:tree-sitter absent:tree-sitter-go \
    absent:tree-sitter-kotlin-codanna no-feature:pedant-syntax/ts-kotlin \
    no-prefix:ra_ap_

check_tree_closure "go core-no-default" \
    -p pedant-core --no-default-features -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types \
    require:pedant-core require:pedant-types \
    feature:syn/visit \
    no-feature:pedant-core/checks no-feature:pedant-core/go-resolution \
    no-feature:pedant-core/semantic \
    absent:pedant-syntax absent:tree-sitter absent:tree-sitter-go \
    absent:tree-sitter-kotlin-codanna no-feature:pedant-syntax/ts-kotlin \
    no-prefix:ra_ap_

check_tree_closure "go graph-default" \
    -p pedant-graph -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-graph member:pedant-core member:pedant-types \
    require:pedant-graph require:pedant-core require:pedant-types \
    feature:serde/rc \
    no-feature:pedant-graph/go no-feature:pedant-core/go-resolution \
    no-feature:pedant-core/checks \
    absent:pedant-syntax absent:tree-sitter absent:tree-sitter-go \
    absent:tree-sitter-kotlin-codanna no-feature:pedant-syntax/ts-kotlin \
    no-prefix:ra_ap_

# `script-ir` and `script-checks` link `pedant-syntax` too, for the
# JavaScript, TypeScript, and Svelte style layer, and that edge must not carry
# the Go or the Kotlin grammar with it. Each row also states what the script
# build does link: the three script grammars, and the judgment surface only
# when `script-checks` asks for it.
check_tree_closure "go core-script-ir" \
    -p pedant-core --no-default-features --features script-ir -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax \
    require:tree-sitter-javascript require:tree-sitter-typescript \
    require:tree-sitter-svelte-ng \
    feature:pedant-core/script-ir \
    feature:pedant-syntax/ts-javascript feature:pedant-syntax/ts-typescript \
    feature:pedant-syntax/ts-svelte \
    no-feature:pedant-core/checks no-feature:pedant-core/script-checks \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    no-feature:pedant-syntax/ts-go absent:tree-sitter-go \
    absent:tree-sitter-python absent:tree-sitter-bash \
    absent:tree-sitter-kotlin-codanna no-feature:pedant-syntax/ts-kotlin \
    no-prefix:ra_ap_

check_tree_closure "go core-script-checks" \
    -p pedant-core --no-default-features --features script-checks -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:syn \
    require:tree-sitter-javascript require:tree-sitter-typescript \
    require:tree-sitter-svelte-ng feature:pedant-syntax/ts-svelte \
    feature:pedant-core/script-checks feature:pedant-core/script-ir \
    feature:pedant-core/checks \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    no-feature:pedant-syntax/ts-go absent:tree-sitter-go \
    absent:tree-sitter-python absent:tree-sitter-bash \
    absent:tree-sitter-kotlin-codanna no-feature:pedant-syntax/ts-kotlin \
    no-prefix:ra_ap_

# The six sibling grammars a Kotlin-enabled build must leave behind.
readonly KOTLIN_ONLY=(
    absent:tree-sitter-go
    absent:tree-sitter-python
    absent:tree-sitter-bash
    absent:tree-sitter-javascript
    absent:tree-sitter-typescript
    absent:tree-sitter-svelte-ng
    no-feature:pedant-syntax/rust
    no-feature:pedant-syntax/ts-go
    no-feature:pedant-syntax/ts-python
    no-feature:pedant-syntax/ts-bash
    no-feature:pedant-syntax/ts-javascript
    no-feature:pedant-syntax/ts-typescript
    no-feature:pedant-syntax/ts-svelte
)

# `kotlin-ir` links `pedant-syntax` as well, for the Kotlin grammar and no other.
check_tree_closure "go core-kotlin-ir" \
    -p pedant-core --no-default-features --features kotlin-ir -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-kotlin-codanna \
    feature:pedant-core/kotlin-ir feature:pedant-syntax/ts-kotlin \
    no-feature:pedant-core/checks no-feature:pedant-core/script-ir \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${KOTLIN_ONLY[@]}" \
    no-prefix:ra_ap_

# `kotlin-checks` adds the judgment over those facts. It brings neither the
# script checks nor their grammars.
check_tree_closure "go core-kotlin-checks" \
    -p pedant-core --no-default-features --features kotlin-checks -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-kotlin-codanna \
    feature:pedant-core/kotlin-checks feature:pedant-core/kotlin-ir \
    feature:pedant-core/checks feature:pedant-syntax/ts-kotlin \
    no-feature:pedant-core/script-ir no-feature:pedant-core/script-checks \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${KOTLIN_ONLY[@]}" \
    no-prefix:ra_ap_

# The six sibling grammars a Python-enabled build must leave behind.
readonly PYTHON_ONLY=(
    absent:tree-sitter-go
    absent:tree-sitter-bash
    absent:tree-sitter-javascript
    absent:tree-sitter-typescript
    absent:tree-sitter-svelte-ng
    absent:tree-sitter-kotlin-codanna
    no-feature:pedant-syntax/rust
    no-feature:pedant-syntax/ts-go
    no-feature:pedant-syntax/ts-bash
    no-feature:pedant-syntax/ts-javascript
    no-feature:pedant-syntax/ts-typescript
    no-feature:pedant-syntax/ts-svelte
    no-feature:pedant-syntax/ts-kotlin
)

# `python-ir` links the Python grammar and no other.
check_tree_closure "go core-python-ir" \
    -p pedant-core --no-default-features --features python-ir -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-python \
    feature:pedant-core/python-ir feature:pedant-syntax/ts-python \
    no-feature:pedant-core/checks no-feature:pedant-core/python-checks \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${PYTHON_ONLY[@]}" \
    no-prefix:ra_ap_

# `python-checks` adds the judgment over those facts, and no other language.
check_tree_closure "go core-python-checks" \
    -p pedant-core --no-default-features --features python-checks -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-python \
    feature:pedant-core/python-checks feature:pedant-core/python-ir \
    feature:pedant-core/checks feature:pedant-syntax/ts-python \
    no-feature:pedant-core/go-ir no-feature:pedant-core/bash-ir \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${PYTHON_ONLY[@]}" \
    no-prefix:ra_ap_

# The six sibling grammars a Bash-enabled build must leave behind.
readonly BASH_ONLY=(
    absent:tree-sitter-go
    absent:tree-sitter-python
    absent:tree-sitter-javascript
    absent:tree-sitter-typescript
    absent:tree-sitter-svelte-ng
    absent:tree-sitter-kotlin-codanna
    no-feature:pedant-syntax/rust
    no-feature:pedant-syntax/ts-go
    no-feature:pedant-syntax/ts-python
    no-feature:pedant-syntax/ts-javascript
    no-feature:pedant-syntax/ts-typescript
    no-feature:pedant-syntax/ts-svelte
    no-feature:pedant-syntax/ts-kotlin
)

# `bash-ir` links the Bash grammar and no other.
check_tree_closure "go core-bash-ir" \
    -p pedant-core --no-default-features --features bash-ir -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-bash \
    feature:pedant-core/bash-ir feature:pedant-syntax/ts-bash \
    no-feature:pedant-core/checks no-feature:pedant-core/bash-checks \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${BASH_ONLY[@]}" \
    no-prefix:ra_ap_

# `bash-checks` adds the judgment over those facts, and no other language.
check_tree_closure "go core-bash-checks" \
    -p pedant-core --no-default-features --features bash-checks -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-bash \
    feature:pedant-core/bash-checks feature:pedant-core/bash-ir \
    feature:pedant-core/checks feature:pedant-syntax/ts-bash \
    no-feature:pedant-core/go-ir no-feature:pedant-core/python-ir \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${BASH_ONLY[@]}" \
    no-prefix:ra_ap_

# ---------------------------------------------------------------------------
# Go-only: the Go grammar and nothing beside it.
# ---------------------------------------------------------------------------

# The seven sibling grammars a Go-enabled build must leave behind, and the
# generic recognizer none of them is needed to turn on.
#
# `pedant-syntax` selects one backend per feature, and `go-resolution` asks for
# `ts-go` alone. `ts-go` is the one `ts-*` feature that does not enable
# `_ts_generic`, so forbidding the seven siblings does not forbid `_ts_generic`:
# it can be turned on by itself, and a one-character slip would compile the
# whole generic recognizer into every Go build with nothing red. The manifest
# claims in prose that a Go-only build compiles no generic recognizer at all,
# and this is where that claim is checked.
readonly OTHER_GRAMMARS=(
    absent:tree-sitter-python
    absent:tree-sitter-javascript
    absent:tree-sitter-typescript
    absent:tree-sitter-bash
    absent:tree-sitter-svelte-ng
    absent:tree-sitter-kotlin-codanna
    no-feature:pedant-syntax/rust
    no-feature:pedant-syntax/ts-python
    no-feature:pedant-syntax/ts-javascript
    no-feature:pedant-syntax/ts-typescript
    no-feature:pedant-syntax/ts-bash
    no-feature:pedant-syntax/ts-svelte
    no-feature:pedant-syntax/ts-kotlin
    no-feature:pedant-syntax/_ts_generic
)

check_tree_closure "go core-go-only" \
    -p pedant-core --no-default-features --features go-resolution -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter require:tree-sitter-go \
    feature:pedant-core/go-resolution feature:pedant-syntax/ts-go \
    no-feature:pedant-core/checks no-feature:pedant-core/semantic \
    absent:line-index \
    "${OTHER_GRAMMARS[@]}" \
    no-prefix:ra_ap_

# `go-ir` reads Go facts from the same grammar, and links no other. It needs
# neither the Go project model nor the generic recognizer.
check_tree_closure "go core-go-ir" \
    -p pedant-core --no-default-features --features go-ir -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-go \
    feature:pedant-core/go-ir feature:pedant-syntax/ts-go \
    no-feature:pedant-core/checks no-feature:pedant-core/go-checks \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${OTHER_GRAMMARS[@]}" \
    no-prefix:ra_ap_

# `go-checks` adds the judgment over those facts, and no other language.
check_tree_closure "go core-go-checks" \
    -p pedant-core --no-default-features --features go-checks -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-core require:pedant-syntax require:tree-sitter-go \
    feature:pedant-core/go-checks feature:pedant-core/go-ir \
    feature:pedant-core/checks feature:pedant-syntax/ts-go \
    no-feature:pedant-core/python-ir no-feature:pedant-core/bash-ir \
    no-feature:pedant-core/go-resolution no-feature:pedant-core/semantic \
    "${OTHER_GRAMMARS[@]}" \
    no-prefix:ra_ap_

check_tree_closure "go graph-go-only" \
    -p pedant-graph --no-default-features --features go -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-graph member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-graph require:pedant-core require:pedant-syntax require:tree-sitter-go \
    feature:pedant-graph/go feature:pedant-core/go-resolution feature:pedant-syntax/ts-go \
    no-feature:pedant-core/checks no-feature:pedant-core/semantic \
    no-feature:pedant-core/resolution-test-support \
    absent:line-index \
    "${OTHER_GRAMMARS[@]}" \
    no-prefix:ra_ap_

# ---------------------------------------------------------------------------
# Unified: both Go features resolved together in one graph.
#
# Cargo unifies features across a build, so the two rows above passing
# separately says nothing about the graph a consumer of both crates gets. This
# is the configuration that ships.
# ---------------------------------------------------------------------------

check_tree_closure "go unified-core-and-graph" \
    -p pedant-core -p pedant-graph --no-default-features \
    --features pedant-core/go-resolution,pedant-graph/go -e "${CLOSURE_EDGE_KINDS}" -- \
    member:pedant-graph member:pedant-core member:pedant-types member:pedant-syntax \
    require:pedant-graph require:pedant-core require:pedant-syntax require:tree-sitter-go \
    feature:pedant-graph/go feature:pedant-core/go-resolution feature:pedant-syntax/ts-go \
    no-feature:pedant-core/checks no-feature:pedant-core/semantic \
    absent:line-index \
    "${OTHER_GRAMMARS[@]}" \
    no-prefix:ra_ap_

assert_no_violations "the Go feature closure drifted."

echo "go dependency closure check: clean"
