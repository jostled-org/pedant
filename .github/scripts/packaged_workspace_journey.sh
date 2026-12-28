#!/usr/bin/env bash
# Shared inputs from the release proof.
declare staging_root workspace_root staged_version repository_root

# The mixed-language repository the packaged binary is asked about.
#
# Search the installed binary for every supported language. JavaScript and
# TypeScript share a project, as do C++, CUDA and HIP.
#
# It is written under the staging root rather than anywhere in the caller's
# tree, so what the journey proves is a binary answering about a repository it
# was pointed at rather than about the workspace it was built from.
write_journey_repository() {
    mkdir -p -- "${journey_root}/crate-a/src" "${journey_root}/scripts" "${journey_root}/web" \
        "${journey_root}/android" \
        || fail "the journey repository could not be created."
    printf '[workspace]\nmembers = ["crate-a"]\nresolver = "3"\n' \
        > "${journey_root}/Cargo.toml" || fail "the journey workspace manifest could not be written."
    printf '[package]\nname = "crate-a"\nversion = "0.1.0"\nedition = "2024"\n' \
        > "${journey_root}/crate-a/Cargo.toml" || fail "the journey package manifest could not be written."
    printf 'pub fn make() -> u8 {\n    1\n}\n' \
        > "${journey_root}/crate-a/src/lib.rs" || fail "the journey library could not be written."
    printf 'fn main() {\n    let value = crate_a::make();\n    assert_eq!(value, 1);\n}\n' \
        > "${journey_root}/crate-a/src/main.rs" || fail "the journey binary could not be written."
    printf 'module example.com/main\n\ngo 1.22\n' \
        > "${journey_root}/go.mod" || fail "the journey module manifest could not be written."
    printf 'package main\n\ntype Node struct{ Name string }\n\nfunc New(name string) *Node { return &Node{Name: name} }\n\nfunc main() { _ = New("root") }\n' \
        > "${journey_root}/main.go" || fail "the journey Go source could not be written."
    printf 'def build():\n    return 1\n' \
        > "${journey_root}/scripts/tool.py" || fail "the journey Python source could not be written."
    printf 'run_it() {\n    printf "hi\\n"\n}\n' \
        > "${journey_root}/scripts/tool.sh" || fail "the journey Bash source could not be written."
    printf 'export function widget() {\n  return 1;\n}\n' \
        > "${journey_root}/web/app.js" || fail "the journey JavaScript source could not be written."
    printf 'export function typed(): number {\n  return 1;\n}\n' \
        > "${journey_root}/web/app.ts" || fail "the journey TypeScript source could not be written."
    printf 'fun assemble(): Int = 1\n' \
        > "${journey_root}/android/Assemble.kt" || fail "the journey Kotlin source could not be written."
    printf 'int value() { return 1; }\n' \
        > "${journey_root}/lib.cpp" || fail "the journey C++ source could not be written."
    printf '__global__ void sum() {}\n' \
        > "${journey_root}/sum.cu" || fail "the journey CUDA source could not be written."
    printf '__global__ void add() {}\n' \
        > "${journey_root}/add.hip" || fail "the journey HIP source could not be written."
    printf 'class Build { static void create() {} }\n' \
        > "${journey_root}/Build.java" || fail "the journey Java source could not be written."
    printf 'class Build { static void Create() {} }\n' \
        > "${journey_root}/Build.cs" || fail "the journey C# source could not be written."
}

# Install the navigation product the way a consumer receives it.
#
# The source is the extracted archive member, inside the generated workspace, so
# the binary this journey runs is built from the bytes crates.io would serve and
# resolves every first-party edge through the patch table the graph checks
# already accepted. `--locked` holds it to that resolution, `--debug` keeps the
# build to what a journey needs rather than what a release needs, and the
# profile is stated rather than inherited so the cost does not depend on the
# caller's environment.
#
# The version assertion is what makes every answer below this run's. An
# operator's own `pedant-snippet` earlier on `PATH` would answer the whole
# journey plausibly, and only its version says which binary spoke.
install_packaged_snippet() {
    read_staged_version "${NAVIGATION_PACKAGE}"
    run_classified journey-install env "CARGO_PROFILE_DEV_DEBUG=0" cargo install \
        --path "${workspace_root}/${NAVIGATION_PACKAGE}-${staged_version}" \
        --root "${journey_install_root}" --debug --locked
    assert_tool_version "${journey_binary}" "${staged_version}" --version
}

# Ask the installed binary one question, and require it to be about the one
# index this journey is over.
#
# The first question states the revision and every later one has to agree with
# it. The processes indexing one tree either state one identity or that
# identity is not the repository's, and no single answer can tell the two apart.
ask_journey() {
    local label="$1"
    shift
    local answer="${staging_root}/capture/journey-${label}.json"
    capture_classified "journey-${label}" "${answer}" \
        "${journey_binary}" "$@" --root "${journey_root}" --format json
    journey_answers=$((journey_answers + 1))
    local stated
    stated="$(journey_field "${label}" '.index_revision')"
    case "${journey_revision}" in
        "") journey_revision="${stated}" ;;
        "${stated}") ;;
        *) fail "the ${label} answer states index ${stated} rather than ${journey_revision}." ;;
    esac
}

# One field of one document the journey collected, which has to be there.
#
# Rendered rather than read raw, because half these fields are numbers and one
# is a boolean, and `jq -e` reports a false or a zero as a failed read. Absence
# is refused here instead: a filter that selected nothing prints nothing, a
# field that is not there prints `null`, and a journey that compared either as
# text would accept a binary answering nothing at all.
#
# One owner, two callers — the command line's answers and the server's session —
# because a second copy of this rule is a second answer to what "the binary said
# nothing" means.
document_field() {
    local document="$1"
    local filter="$2"
    local subject="$3"
    local reported
    reported="$(jq -r "${filter} | tostring" "${document}")" \
        || fail "${subject} could not be read for [${filter}]."
    case "${reported}" in
        "" | null) fail "${subject} states no [${filter}]." ;;
        *) ;;
    esac
    printf '%s\n' "${reported}"
}

# One field of one answer the command line printed.
journey_field() {
    local label="$1"
    document_field "${staging_root}/capture/journey-${label}.json" "$2" "the ${label} answer"
}

# One field of one answer is what it has to be.
assert_journey_field() {
    local label="$1"
    local filter="$2"
    local expected="$3"
    local reported
    reported="$(journey_field "${label}" "${filter}")"
    test "${reported}" = "${expected}" \
        || fail "the ${label} answer states [${reported}] rather than [${expected}]."
}

# Every question this product publishes, asked of the packaged binary.
#
# One field per answer and never only the exit status: a binary that printed an
# empty envelope for every question would exit zero every time. The graph
# questions are here for the same reason the all-language search is — a feature
# closure that arrived at the registry without its graph producers would answer
# the others and refuse these.
assert_packaged_cli_journey() {
    local make_id main_id project_id
    ask_journey projects list-projects
    assert_journey_field projects '[.result[].language] | sort | unique | join(",")' \
        "bash,c_sharp,cpp,go,java,kotlin,python,rust,type_script"
    project_id="$(journey_field projects \
        '[.result[] | select(.unit == "crate-a::bin::crate-a")][0].handle.id')"

    ask_journey languages search "" --mode contains
    assert_journey_field languages '[.result[].language] | unique | join(",")' \
        "bash,c_sharp,cpp,cuda,go,hip,java,java_script,kotlin,python,rust,type_script"

    ask_journey search search make --mode exact --language rust
    assert_journey_field search '.result | length' 1
    make_id="$(journey_field search '.result[0].handle.id')"

    ask_journey entry search main --mode exact --language rust
    assert_journey_field entry '.result | length' 1
    main_id="$(journey_field entry '.result[0].handle.id')"

    ask_journey outline outline crate-a/src/lib.rs
    assert_journey_field outline '.result.structures | length' 1

    ask_journey read read "${journey_revision}" "${make_id}"
    assert_journey_field read '.result.structure.qualified_name' "crate-a/src/lib.rs::make"

    ask_journey at at main.go 5
    assert_journey_field at '.result.structure.qualified_name' "main.go::New"

    ask_journey relations relations "${journey_revision}" "${main_id}" \
        --direction outgoing --max-depth 2 --edge-kind call --certainty resolved
    assert_journey_field relations '[.result[].edges[].kind] | join(",")' call

    ask_journey path path "${journey_revision}" "${main_id}" \
        "${journey_revision}" "${make_id}" --edge-kind call --certainty resolved
    assert_journey_field path '.result.selected.edges | length' 1

    ask_journey analysis graph "${journey_revision}" "${project_id}" components \
        --edge-kind call --certainty resolved
    assert_journey_field analysis '.result.mode' components
}

# The packaged server, fed one session on standard input.
#
# A function rather than a command line, because the transport reads its
# requests from a file and the one capture owner takes a command rather than a
# redirection. Standard input closing is the client disconnecting, which is what
# ends a stdio session.
serve_journey_mcp() {
    "${journey_binary}" mcp --root "${journey_root}" < "${staging_root}/capture/journey-requests.jsonl"
}

# One field of the server's session, read out of the responses it wrote.
mcp_field() {
    document_field "${staging_root}/capture/journey-mcp.jsonl" "$1" "the packaged MCP session"
}

# The same session, over the same repository, through the other transport.
#
# The listing is required whole rather than searched: a build that reached the
# registry without its graph producers serves five of these eight, and every
# membership check the five satisfy would pass. Parity is the claim the other
# readings cannot make — two transports that each answer plausibly and
# differently are two products, and the bytes are where that shows.
assert_packaged_mcp_journey() {
    local served cli
    cat > "${staging_root}/capture/journey-requests.jsonl" <<'REQUESTS' || fail "the packaged MCP session could not be written."
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"packaged-workspace-proof","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_projects","arguments":{}}}
REQUESTS
    capture_classified journey-mcp "${staging_root}/capture/journey-mcp.jsonl" serve_journey_mcp
    journey_answers=$((journey_answers + 1))

    served="$(mcp_field 'select(.id == 2) | [.result.tools[].name] | join(",")')"
    test "${served}" = "list_projects,search_symbols,outline_file,read_structure,structure_at,query_relations,find_path,analyze_graph" \
        || fail "the packaged server lists [${served}] rather than this product's eight tools."
    served="$(mcp_field 'select(.id == 2) | [.result.tools[] | select(.annotations.readOnlyHint == true and .annotations.idempotentHint == true and .annotations.openWorldHint == false)] | length')"
    test "${served}" = "${NAVIGATION_TOOL_COUNT}" \
        || fail "the packaged server annotates ${served} tools read-only, idempotent, and closed-world."
    served="$(mcp_field 'select(.id == 3) | .result.isError')"
    test "${served}" = "false" \
        || fail "the packaged server answered its own listed tool with an error."

    served="$(mcp_field 'select(.id == 3) | .result.content[0].text' | jq -S -c .)" \
        || fail "the packaged server's answer is not one JSON document."
    cli="$(jq -S -c . "${staging_root}/capture/journey-projects.json")" \
        || fail "the packaged CLI answer is not one JSON document."
    test "${served}" = "${cli}" \
        || fail "the two transports answer one question differently:"$'\n'"${served}"$'\n'"${cli}"
}

# No answer this journey collected names the tree the proof was started from.
#
# The binary, the repository, and the install root are all this run's own, so a
# path from the caller's checkout in any of them means something resolved
# through the workspace rather than through the archives — which is the failure
# the whole proof exists to catch, arriving one stage later than the graph
# checks look.
#
# A pure forbid needs both halves. The search's status is split rather than
# discarded — 0 is the leak, 1 is a clean capture set, and anything else is a
# matcher that never ran — because `|| true` gave a broken matcher, an unreadable
# capture directory, and a glob that selected nothing the same empty answer a
# clean run gives.
#
# The other half is the range. Ripgrep reports "no file matched" and "no file was
# searched" identically, so the captures are counted here and held to the number
# of answers the two journeys collected. Every answer leaves a document and a
# diagnostic stream, and the session is fed one request script, so the count is
# comfortably above that floor; what the floor rejects is a directory the search
# never opened.
assert_no_checkout_leakage() {
    local leaked capture read_status=0 searched=0
    for capture in "${staging_root}/capture"/journey-*; do
        test -e "${capture}" || continue
        searched=$((searched + 1))
    done
    test "${searched}" -ge "${journey_answers}" \
        || fail "the leakage search ranges over ${searched} captures for ${journey_answers} collected journey answers."
    rg_status -N -l -F -g 'journey-*' -e "${repository_root}/" -- "${staging_root}/capture" \
        || read_status=$?
    leaked="${RG_OUTPUT}"
    case "${read_status}" in
        0) fail "a packaged journey answer names the original checkout: ${leaked}" ;;
        1) ;;
        *) unavailable "the packaged journey answers could not be searched for checkout paths." ;;
    esac
}

# Install the packaged navigation product and complete both transports over one
# repository of this run's own.
run_packaged_snippet_journey() {
    journey_root="${staging_root}/journey"
    journey_install_root="${staging_root}/install"
    journey_binary="${journey_install_root}/bin/${NAVIGATION_BINARY}"
    write_journey_repository
    install_packaged_snippet
    assert_packaged_cli_journey
    assert_packaged_mcp_journey
    assert_no_checkout_leakage
}
