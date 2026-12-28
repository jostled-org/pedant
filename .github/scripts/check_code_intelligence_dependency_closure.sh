#!/usr/bin/env bash
#
# Prove the code-intelligence feature graph is closed in every direction.
# Each profile must load exactly its selected grammars and graph dependencies.
# Every profile excludes the judgment and semantic tiers, process and network clients.
# Reads the workspace and writes no file. Exit 0 clean, exit 1 on violation.

set -euo pipefail

script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || script_dir=""
if [ -z "${script_dir}" ] || [ ! -r "${script_dir}/repository_check_lib.sh" ]; then
    echo "error: cannot resolve the directory holding ${BASH_SOURCE[0]}" >&2
    exit 75
fi
# shellcheck source-path=SCRIPTDIR
# shellcheck source=repository_check_lib.sh
. "${script_dir}/repository_check_lib.sh" || exit 75
# shellcheck source-path=SCRIPTDIR
# shellcheck source=code_intelligence_profiles.sh
. "${script_dir}/code_intelligence_profiles.sh" || exit 75

cd_repo_root
require_tools cargo jq rg

# The package every row below selects a profile of.
readonly ROOT=(-p pedant-snippet -e "${CLOSURE_EDGE_KINDS}")

# The three workspace members every profile reaches, and the two it reaches only
# behind a graph feature.
readonly SYNTAX_MEMBERS=(
    member:pedant-snippet
    member:pedant-types
    member:pedant-syntax
)
readonly GRAPH_MEMBERS=(
    "${SYNTAX_MEMBERS[@]}"
    member:pedant-core
    member:pedant-graph
)

# The edges the manifest must declare directly rather than inherit.
readonly BASE_EDGES=(
    direct:pedant-types
    direct:pedant-syntax
    direct:notify
    direct:ignore
    direct:sha2
)

# The completed product's two transports and the runtime they need.
readonly PRODUCT_EDGES=(
    direct:clap
    direct:rmcp
    direct:serde
    direct:serde_json
    direct:thiserror
    direct:tokio
)

# What no profile may reach, whatever it selected.
#
# The judgment surface and the semantic tier are `pedant-core` features one
# forwarding entry away. `script-ir` is the script half of the judgment
# surface's facts: it links the Svelte grammar, which no snippet feature
# selects, and exists only for `script-checks`. rust-analyzer is a whole toolchain behind the second of
# them, and `line-index` is the package that arrives with it, so both spellings
# are refused. The HTTP clients are named because a navigation product that
# grew one would still pass every feature claim above it.
#
# The two ECMAScript rows are forward-declared. The `typescript-graph-extraction`
# specification extends this same index with ECMAScript project slices, and this
# plan states that no profile it ships selects that resolution. The rows use the
# names that specification gives the two default-off features:
# `pedant-core/ecmascript-resolution`, and `pedant-graph/ecmascript`, which
# selects it. Neither manifest declares its feature yet, and Cargo resolves no
# undeclared feature, so a row with any other spelling could never match and
# would stay dead after the features land. Naming them now means the row that
# would first enable one arrives red rather than silently widening a closure
# nobody re-read.
#
# The four `tokio` rows and `tempfile` are the completed product's own risk.
# The binary selects `rt` and `time` for the stdio server's shutdown path, and
# each of the four is one list entry away: `process` is a spawner, `net` is a
# socket, `fs` is a writer, and `signal` is a second way to reach the process
# table. `tempfile` is the same claim as a package — a crate whose whole job is
# creating files, admitted into no production profile. All five are universal
# because the claim is: there is no profile of a read-only navigator in which a
# process spawner is correct.
#
# `rustix` is the same claim for the one system-call crate in the closure.
# `pedant-types` reaches it on Unix for the confined open, which walks a path
# with `openat` and `readlinkat`, and that needs `fs` and nothing else. Its
# `net`, `process`, `runtime`, and `pipe` features are each one list entry
# away, and `runtime` is a raw `execve`; stating the exact set refuses every one
# of them, including the ones a later release adds. The row also requires the
# package, so it holds only where `cargo tree` reads a Unix host, which every
# runner of this script is.
readonly UNIVERSAL_FORBIDS=(
    no-feature:tokio/process
    no-feature:tokio/net
    no-feature:tokio/fs
    no-feature:tokio/signal
    "only-features:rustix/alloc,fs,std"
    absent:tempfile
    no-feature:pedant-core/checks
    no-feature:pedant-core/semantic
    no-feature:pedant-core/script-ir
    no-feature:pedant-core/resolution-test-support
    no-feature:pedant-core/ecmascript-resolution
    no-feature:pedant-graph/ecmascript
    no-prefix:ra_ap_
    absent:line-index
    absent:reqwest
    absent:ureq
    absent:hyper
)

# Every label a row below entered, one per line.
#
# Recorded as each row runs, and read once at the foot of this file. A list of
# the rows this file ought to state would be a second authority beside the
# shared table; what this is instead is a reading of what happened.
CHECKED_PROFILES=""

# One row's cargo arguments, in `CODE_INTELLIGENCE_ARGS`, and its label kept.
#
# The shared profile table is the one authority for which features a named
# profile selects, and for the refusal a label it does not carry earns — a row
# naming a profile that does not exist is this file misspelling itself rather
# than a closure that drifted. Four sections across two files had written that
# refusal out.
#
# The grammar forbids are reset here rather than left to each row, so a row that
# states no grammar set of its own forbids no grammar instead of inheriting the
# previous row's.
profile_args() {
    code_intelligence_require_profile_args "$1"
    CODE_INTELLIGENCE_NO_OTHER_GRAMMAR=()
    CHECKED_PROFILES="${CHECKED_PROFILES}$1
"
}

# No feature at all: the transports, the runtime, and neither a parser nor a
# resolver.

profile_args snippet-no-features
code_intelligence_no_other_grammar absent:
check_tree_closure "code-intelligence snippet-no-features" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:pedant-snippet \
    no-feature:pedant-syntax/rust \
    no-feature:pedant-syntax/_ts \
    no-feature:pedant-syntax/_ts_generic \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

# One language at a time: that grammar, and no other.
# Rust uses syn. Go uses its own declaration inventory. The other parsers use the generic recognizer.

profile_args snippet-lang-rust
code_intelligence_no_other_grammar absent:
check_tree_closure "code-intelligence snippet-lang-rust" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:syn \
    feature:pedant-syntax/rust feature:syn/visit \
    no-feature:pedant-syntax/_ts \
    no-feature:pedant-syntax/_ts_generic \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-go
code_intelligence_no_other_grammar absent: tree-sitter-go
check_tree_closure "code-intelligence snippet-lang-go" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-go \
    feature:pedant-syntax/ts-go feature:pedant-syntax/_ts \
    no-feature:pedant-syntax/rust \
    no-feature:pedant-syntax/_ts_generic \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-python
code_intelligence_no_other_grammar absent: tree-sitter-python
check_tree_closure "code-intelligence snippet-lang-python" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-python \
    feature:pedant-syntax/ts-python feature:pedant-syntax/_ts_generic \
    no-feature:pedant-syntax/rust \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-javascript
code_intelligence_no_other_grammar absent: tree-sitter-javascript
check_tree_closure "code-intelligence snippet-lang-javascript" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-javascript \
    feature:pedant-syntax/ts-javascript feature:pedant-syntax/_ts_generic \
    no-feature:pedant-syntax/rust \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-typescript
code_intelligence_no_other_grammar absent: tree-sitter-typescript
check_tree_closure "code-intelligence snippet-lang-typescript" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-typescript \
    feature:pedant-syntax/ts-typescript feature:pedant-syntax/_ts_generic \
    no-feature:pedant-syntax/rust \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-bash
code_intelligence_no_other_grammar absent: tree-sitter-bash
check_tree_closure "code-intelligence snippet-lang-bash" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-bash \
    feature:pedant-syntax/ts-bash feature:pedant-syntax/_ts_generic \
    no-feature:pedant-syntax/rust \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-kotlin
code_intelligence_no_other_grammar absent: tree-sitter-kotlin-codanna
check_tree_closure "code-intelligence snippet-lang-kotlin" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${SYNTAX_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-kotlin-codanna \
    feature:pedant-syntax/ts-kotlin feature:pedant-syntax/_ts_generic \
    no-feature:pedant-syntax/rust \
    no-feature:syn/visit \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

# Resolved languages: the substrate and the projector, and nothing above them.
#
# `graph-rust` is where the judgment surface would arrive if it ever did:
# `pedant-core` with its default features on is the linter. The row states the
# resolution packages it must reach and forbids every feature above them.

profile_args snippet-graph-rust
code_intelligence_no_other_grammar absent:
check_tree_closure "code-intelligence snippet-graph-rust" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${GRAPH_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    direct:pedant-core direct:pedant-graph \
    require:syn require:toml require:semver \
    feature:pedant-syntax/rust \
    no-feature:pedant-core/go-resolution \
    no-feature:pedant-graph/go \
    no-feature:pedant-syntax/_ts \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-go
code_intelligence_no_other_grammar absent: tree-sitter-go
check_tree_closure "code-intelligence snippet-graph-go" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${GRAPH_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    direct:pedant-core direct:pedant-graph \
    require:tree-sitter-go \
    feature:pedant-graph/go \
    feature:pedant-core/go-resolution \
    feature:pedant-syntax/ts-go \
    no-feature:pedant-syntax/rust \
    no-feature:pedant-syntax/_ts_generic \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

# Native and managed grammars and local graph producers.

profile_args snippet-lang-cpp
code_intelligence_no_other_grammar absent: tree-sitter-cpp
check_tree_closure "code-intelligence snippet-lang-cpp" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${SYNTAX_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-cpp feature:pedant-syntax/ts-cpp feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-cuda
code_intelligence_no_other_grammar absent: tree-sitter-cuda
check_tree_closure "code-intelligence snippet-lang-cuda" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${SYNTAX_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-cuda feature:pedant-syntax/ts-cuda feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-hip
code_intelligence_no_other_grammar absent: tree-sitter-cuda
check_tree_closure "code-intelligence snippet-lang-hip" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${SYNTAX_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-cuda feature:pedant-syntax/ts-hip feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-java
code_intelligence_no_other_grammar absent: tree-sitter-java
check_tree_closure "code-intelligence snippet-lang-java" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${SYNTAX_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-java feature:pedant-syntax/ts-java feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-lang-csharp
code_intelligence_no_other_grammar absent: tree-sitter-c-sharp
check_tree_closure "code-intelligence snippet-lang-csharp" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${SYNTAX_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-c-sharp feature:pedant-syntax/ts-csharp feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-ecmascript
code_intelligence_no_other_grammar absent: tree-sitter-javascript tree-sitter-typescript
check_tree_closure "code-intelligence snippet-graph-ecmascript" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-javascript require:tree-sitter-typescript feature:pedant-syntax/ts-javascript feature:pedant-syntax/ts-typescript feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-python
code_intelligence_no_other_grammar absent: tree-sitter-python
check_tree_closure "code-intelligence snippet-graph-python" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-python feature:pedant-syntax/ts-python feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-cpp
code_intelligence_no_other_grammar absent: tree-sitter-cpp
check_tree_closure "code-intelligence snippet-graph-cpp" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-cpp feature:pedant-syntax/ts-cpp feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-cuda
code_intelligence_no_other_grammar absent: tree-sitter-cpp tree-sitter-cuda
check_tree_closure "code-intelligence snippet-graph-cuda" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-cpp require:tree-sitter-cuda feature:pedant-syntax/ts-cuda feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/ts-cpp feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-hip
code_intelligence_no_other_grammar absent: tree-sitter-cpp tree-sitter-cuda
check_tree_closure "code-intelligence snippet-graph-hip" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-cpp require:tree-sitter-cuda feature:pedant-syntax/ts-hip feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/ts-cpp feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-java
code_intelligence_no_other_grammar absent: tree-sitter-java
check_tree_closure "code-intelligence snippet-graph-java" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-java feature:pedant-syntax/ts-java feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-kotlin
code_intelligence_no_other_grammar absent: tree-sitter-kotlin-codanna
check_tree_closure "code-intelligence snippet-graph-kotlin" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-kotlin-codanna feature:pedant-syntax/ts-kotlin feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-csharp
code_intelligence_no_other_grammar absent: tree-sitter-c-sharp
check_tree_closure "code-intelligence snippet-graph-csharp" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-c-sharp feature:pedant-syntax/ts-csharp feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-graph-bash
code_intelligence_no_other_grammar absent: tree-sitter-bash
check_tree_closure "code-intelligence snippet-graph-bash" \
    "${ROOT[@]}" "${CODE_INTELLIGENCE_ARGS[@]}" -- "${GRAPH_MEMBERS[@]}" "${BASE_EDGES[@]}" "${PRODUCT_EDGES[@]}" \
    require:tree-sitter require:tree-sitter-bash feature:pedant-syntax/ts-bash feature:pedant-core/local-resolution feature:pedant-graph/local direct:pedant-core direct:pedant-graph feature:pedant-syntax/_ts_generic no-feature:pedant-syntax/rust \
    "${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}" "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-combined
code_intelligence_no_other_grammar absent: tree-sitter-go tree-sitter-typescript
check_tree_closure "code-intelligence snippet-combined" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${GRAPH_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    direct:pedant-core direct:pedant-graph \
    require:syn require:tree-sitter-go require:tree-sitter-typescript \
    feature:pedant-syntax/rust \
    feature:pedant-syntax/ts-go \
    feature:pedant-syntax/ts-typescript \
    feature:pedant-graph/go \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

# The installed application, and everything the crate publishes at once.
#
# `--all-features` must reach no further than the default. The two rows are
# stated separately because that is the claim: a feature added without a place
# in `default` would show up here and nowhere else.

readonly INSTALLED=(
    require:syn
    require:tree-sitter
    require:tree-sitter-go
    require:tree-sitter-python
    require:tree-sitter-javascript
    require:tree-sitter-typescript
    require:tree-sitter-bash
    require:tree-sitter-kotlin-codanna
    require:tree-sitter-cpp require:tree-sitter-cuda require:tree-sitter-java require:tree-sitter-c-sharp
    feature:pedant-syntax/ts-cpp feature:pedant-syntax/ts-cuda feature:pedant-syntax/ts-hip
    feature:pedant-syntax/ts-java feature:pedant-syntax/ts-csharp
    feature:pedant-core/local-resolution feature:pedant-graph/local
    feature:pedant-syntax/rust
    feature:pedant-syntax/ts-go
    feature:pedant-syntax/ts-python
    feature:pedant-syntax/ts-javascript
    feature:pedant-syntax/ts-typescript
    feature:pedant-syntax/ts-bash
    feature:pedant-syntax/ts-kotlin
    feature:pedant-syntax/_ts_generic
    feature:pedant-core/go-resolution
    feature:pedant-graph/go
)

profile_args snippet-default
code_intelligence_no_other_grammar absent: "${SNIPPET_GRAMMARS[@]}"
check_tree_closure "code-intelligence snippet-default" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${GRAPH_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    direct:pedant-core direct:pedant-graph \
    "${INSTALLED[@]}" \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

profile_args snippet-all-features
code_intelligence_no_other_grammar absent: "${SNIPPET_GRAMMARS[@]}"
check_tree_closure "code-intelligence snippet-all-features" \
    "${ROOT[@]}" ${CODE_INTELLIGENCE_ARGS[@]+"${CODE_INTELLIGENCE_ARGS[@]}"} -- \
    "${GRAPH_MEMBERS[@]}" \
    "${BASE_EDGES[@]}" \
    "${PRODUCT_EDGES[@]}" \
    direct:pedant-core direct:pedant-graph \
    "${INSTALLED[@]}" \
    ${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]+"${CODE_INTELLIGENCE_NO_OTHER_GRAMMAR[@]}"} \
    "${UNIVERSAL_FORBIDS[@]}"

# Every profile the shared table states was given a row above.
code_intelligence_assert_every_profile_ran \
    "${CHECKED_PROFILES}" "the code-intelligence closure"

assert_no_violations "the code-intelligence feature closure drifted."

echo "code intelligence dependency closure check: clean"
