#!/usr/bin/env bash
# Shared inputs from the release proof.
declare tool_root warm_state clone_root repository_root staging_root archive_root workspace_root target_root
declare -a release_order

# Whether one tool binary exists and reports the version this proof pinned it
# to. A question rather than a refusal, because the warm probe below asks it of
# binaries that are allowed to be absent.
tool_reports_version() {
    local binary="$1"
    local expected="$2"
    shift 2
    test -x "${binary}" || return 1
    local reported
    reported="$("${binary}" "$@" 2> /dev/null)" || return 1
    case "${reported}" in
        *"${expected}"*) ;;
        *) return 1 ;;
    esac
}

# One installed tool is the pinned version, or this proof describes something
# else.
assert_tool_version() {
    local binary="$1"
    local expected="$2"
    shift 2
    tool_reports_version "${binary}" "${expected}" "$@" \
        || fail "${binary} reports [$("${binary}" "$@" 2>&1 || true)] rather than ${expected}."
}

# The semantic checker `release-plz update` consults to decide whether this
# tree's API change forces a major version.
#
# Already-installed is answered before installing, not by Cargo's own
# already-installed message: the question the proof needs answered is whether
# the binary in that root is the version the pinned revision builds, and only
# the binary can say.
install_semver_checks() {
    if tool_reports_version "${tool_root}/bin/cargo-semver-checks" \
        "${SEMVER_CHECKS_VERSION}" semver-checks --version; then
        return 0
    fi
    run_classified install-semver-checks cargo install \
        --git https://github.com/obi1kenobi/cargo-semver-checks \
        --rev "${SEMVER_CHECKS_REVISION}" --locked \
        --root "${tool_root}" cargo-semver-checks
    assert_tool_version "${tool_root}/bin/cargo-semver-checks" \
        "${SEMVER_CHECKS_VERSION}" semver-checks --version
}

# The tool that stages every version, requirement, changelog, and lockfile.
install_release_plz() {
    if tool_reports_version "${tool_root}/bin/release-plz" \
        "${RELEASE_PLZ_VERSION}" --version; then
        return 0
    fi
    run_classified install-release-plz cargo install \
        --git https://github.com/release-plz/release-plz \
        --rev "${RELEASE_PLZ_REVISION}" --locked \
        --root "${tool_root}" release-plz
    assert_tool_version "${tool_root}/bin/release-plz" \
        "${RELEASE_PLZ_VERSION}" --version
}

# Both pinned tools, in the order the release proof needs them.
#
# cargo-semver-checks first, because a release-plz that could not find it would
# stage a version the registry would reject, and the proof would compile the
# wrong release. A warm root is skipped whole: the state that decided it is the
# same probe either installation would have to satisfy.
install_pinned_tools() {
    case "${warm_state}" in
        warm) return 0 ;;
        *) ;;
    esac
    install_semver_checks
    install_release_plz
}

# Let release-plz stage the release, then commit what it wrote.
#
# The versions, requirements, changelogs, and lockfile are its output and never
# this script's: a proof that computed a version would be checking its own
# arithmetic rather than the release. The second commit exists because
# `cargo package --locked` refuses a dirty tree, and the staged tree is exactly
# what has to be packaged.
run_release_update() {
    cd -- "${clone_root}" || fail "could not enter the isolated clone."
    run_classified release-update env "PATH=${tool_root}/bin:${PATH}" \
        "${tool_root}/bin/release-plz" update
    cd -- "${repository_root}" || fail "could not return to the repository."
    git -C "${clone_root}" add --all \
        || fail "the release-plz update could not be staged."
    if git -C "${clone_root}" diff --cached --quiet; then
        fail "release-plz staged no version, requirement, or changelog change."
    fi
    isolated_commit "${RELEASE_STAGING_SUBJECT}"
}

# What release-plz decided, read once and consulted everywhere.
read_staged_metadata() {
    staged_metadata="${staging_root}/capture/staged-metadata.json"
    archive_metadata="${staging_root}/capture/archive-metadata.json"
    release_order_json="$(printf '%s\n' "${release_order[@]}" \
        | jq -R -s -c 'split("\n") | map(select(length > 0))')"
    capture_classified staged-metadata "${staged_metadata}" \
        cargo metadata --no-deps --format-version 1 \
        --manifest-path "${clone_root}/Cargo.toml"
    read_release_versions
}

# The version release-plz staged for every released package, left in
# ${release_versions} index-parallel with ${release_order}.
#
# One pass over the document rather than one per lookup. The four sites that
# need a version ask for eight each, and a reader spawned thirty-two times to
# re-run the same assertion over the same file states that assertion no better
# than a reader spawned once.
read_release_versions() {
    local listing version
    listing="$(jq -er --argjson names "${release_order_json}" \
        '. as $metadata
         | $names[] as $name
         | [$metadata.packages[] | select(.name == $name) | .version]
         | if length == 1 then .[0]
           else error("release-plz staged no single version for " + $name) end' \
        "${staged_metadata}")" \
        || fail "release-plz staged no single version for every released package."
    release_versions=()
    while IFS= read -r version; do
        test -n "${version}" || continue
        release_versions+=("${version}")
    done <<< "${listing}"
    test "${#release_versions[@]}" -eq "${RELEASE_PACKAGE_COUNT}" \
        || fail "the staged metadata carries ${#release_versions[@]} versions rather than ${RELEASE_PACKAGE_COUNT}."
}

# The version release-plz staged for one package, left in ${staged_version}.
read_staged_version() {
    local wanted="$1" index
    for index in "${!release_order[@]}"; do
        if [ "${release_order[index]}" = "${wanted}" ]; then
            staged_version="${release_versions[index]}"
            return 0
        fi
    done
    fail "the release order does not name ${wanted}."
}

# Clear the one archive path this run is about to write, and nothing else.
#
# Absence before the invocation is what makes the archive afterwards this
# run's. Deleting the whole package directory would work too, and would throw
# away every unrelated archive the caller's target root holds.
remove_prior_archive() {
    local archive="$1"
    if [ -L "${archive}" ]; then
        fail "the expected archive path is a symlink: ${archive}"
    fi
    if [ -e "${archive}" ]; then
        test -f "${archive}" || fail "the expected archive path is not a regular file: ${archive}"
        rm -f -- "${archive}" || fail "the prior archive could not be removed: ${archive}"
    fi
}

# One packaged archive normalizes to exactly the package it claims to be.
assert_extracted_identity() {
    local name="$1"
    local version="$2"
    local reported
    reported="$(jq -r '[.packages[] | "\(.name) \(.version)"] | join(", ")' \
        "${staging_root}/capture/extracted-${name}.json")"
    test "${reported}" = "${name} ${version}" \
        || fail "the ${name} archive normalizes to [${reported}] rather than [${name} ${version}]."
}

# One string as a regular expression that matches exactly itself.
#
# A package name and a version become a pattern here, and a version is mostly
# separators: `.` matches any character, and `+` and its neighbours mean
# something too. Escaping every character that is not plainly a literal is what
# makes an anchored prefix test mean the prefix. `-F` would answer the escaping
# but takes the anchor away with it, and the anchor is half the claim.
regex_escaped() {
    local subject="$1" escaped="" index=0 character
    while [ "${index}" -lt "${#subject}" ]; do
        character="${subject:${index}:1}"
        case "${character}" in
            [A-Za-z0-9_/-]) ;;
            *) escaped="${escaped}\\" ;;
        esac
        escaped="${escaped}${character}"
        index=$((index + 1))
    done
    printf '%s' "${escaped}"
}

# Unpack one archive into the generated workspace and read what it holds.
#
# The listing is taken on its own, and its status is tar's alone. Read through a
# pipeline answered with `|| true`, an archive tar could not open and a matcher
# that never ran both produced the empty string the confinement test accepts — a
# proof that the archive holds nothing outside its package directory, from a run
# that never saw the archive.
#
# The matcher's own status is then split three ways. Inverted, 0 means an entry
# outside the package directory, 1 means every entry is inside it, and anything
# else is a reader that failed — which is an unavailable machine and not a clean
# archive.
extract_archive() {
    local name="$1"
    local version="$2"
    local archive="${archive_root}/${name}-${version}.crate"
    local extracted="${workspace_root}/${name}-${version}"
    local listing stray read_status=0
    listing="$(tar -tzf "${archive}")" \
        || fail "the ${name} archive could not be listed."
    # A here-string carries a trailing newline, so an empty listing reaches the
    # matcher as one empty line and is refused as a stray entry with nothing to
    # name. Refuse it here, where it can be named for what it is.
    test -n "${listing}" \
        || fail "the ${name} archive lists no entry at all."
    # The prefix is escaped before it becomes a pattern. Spliced in raw, the
    # version's `.` separators matched any character, so the inverted test was
    # looser than the sentence above it claims.
    rg_status_over "${listing}" -N -v -e "^$(regex_escaped "${name}-${version}/")" \
        || read_status=$?
    stray="${RG_OUTPUT}"
    case "${read_status}" in
        0) fail "the ${name} archive holds entries outside ${name}-${version}/: ${stray}" ;;
        1) ;;
        *) unavailable "the ${name} archive listing could not be read for stray entries." ;;
    esac
    tar -xzf "${archive}" -C "${workspace_root}" \
        || fail "the ${name} archive could not be extracted."
    test -d "${extracted}" \
        || fail "the ${name} archive holds no ${name}-${version}/ tree."
    capture_classified "extracted-${name}" \
        "${staging_root}/capture/extracted-${name}.json" \
        cargo metadata --no-deps --format-version 1 \
        --manifest-path "${extracted}/Cargo.toml"
    assert_extracted_identity "${name}" "${version}"
}

# Package all eight members, then unpack every archive this run produced.
#
# One workspace-wide invocation rather than eight per-member ones, because a
# member is packaged against the versions release-plz just staged and those
# versions are not on crates.io yet. Packaged alone, `pedant-core` would ask the
# registry for a `pedant-types` that will not exist until publication; packaged
# together, Cargo resolves each sibling from the workspace it is packaging.
#
# Every expected archive path is cleared before Cargo runs and required after
# it, so each archive is provably this run's rather than an earlier one's.
package_archives() {
    local name archive
    for name in "${release_order[@]}"; do
        read_staged_version "${name}"
        archive="${target_root}/package/${name}-${staged_version}.crate"
        remove_prior_archive "${archive}"
    done
    run_classified package-workspace cargo package --manifest-path "${clone_root}/Cargo.toml" \
        --workspace --locked --no-verify
    for name in "${release_order[@]}"; do
        read_staged_version "${name}"
        archive="${target_root}/package/${name}-${staged_version}.crate"
        test -f "${archive}" \
            || fail "cargo package produced no archive at ${archive}."
        cp -- "${archive}" "${archive_root}/${name}-${staged_version}.crate" \
            || fail "the ${name} archive could not be copied into the staging root."
        extract_archive "${name}" "${staged_version}"
    done
}

# Which packages the packaged manifests actually depend on.
#
# Read from the archives rather than from this repository, because the archives
# are what a consumer receives: a path dependency that survived packaging, or a
# requirement Cargo rewrote, shows up here and nowhere else.
derive_first_party_edges() {
    local name
    : > "${staging_root}/archive-edges.json"
    for name in "${release_order[@]}"; do
        jq -c --argjson names "${release_order_json}" \
            '.packages[] as $package
             | $package.dependencies[]
             | select(.name as $candidate | ($names | index($candidate)) != null)
             | {consumer: $package.name, dependency: .name, req: .req}' \
            "${staging_root}/capture/extracted-${name}.json" \
            >> "${staging_root}/archive-edges.json"
    done
    inbound_packages="$(jq -r -s --argjson names "${release_order_json}" \
        '[.[].dependency] as $inbound
         | $names
         | map(select(. as $name | ($inbound | index($name)) != null))
         | .[]' \
        "${staging_root}/archive-edges.json")"
}

# The generated workspace: eight archive members, and a patch entry for exactly
# the packages something in that workspace depends on.
write_archive_manifest() {
    local name
    {
        printf '[workspace]\n'
        printf 'resolver = "3"\n'
        printf 'members = [\n'
        for name in "${release_order[@]}"; do
            read_staged_version "${name}"
            printf '    "%s-%s",\n' "${name}" "${staged_version}"
        done
        printf ']\n\n'
        printf '[patch.crates-io]\n'
        if [ -n "${inbound_packages}" ]; then
            while IFS= read -r name; do
                read_staged_version "${name}"
                printf '%s = { path = "%s-%s" }\n' "${name}" "${name}" "${staged_version}"
            done <<< "${inbound_packages}"
        fi
    } > "${workspace_root}/Cargo.toml"
}

# Build the workspace the archives are compiled in.
generate_archive_workspace() {
    derive_first_party_edges
    write_archive_manifest
}

# The patch set is the inbound edge set — no wider, no narrower.
#
# A wider one hides a package that no longer needs patching; a narrower one
# lets a first-party edge fall through to crates.io, which is the exact failure
# this proof exists to catch.
#
# The required set is read back out of the metadata Cargo produced for the
# generated workspace, not out of the variable that wrote the manifest. A check
# that compared this manifest against its own input would agree with itself
# however wrong both of them were.
assert_patch_set_is_exact() {
    local required written read_status=0
    required="$(jq -r --argjson names "${release_order_json}" \
        'def first_party: . as $candidate | ($names | index($candidate)) != null;
         [.packages[]
          | select(.name | first_party)
          | .dependencies[]
          | select(.name | first_party)
          | .name] as $inbound
         | $names
         | map(select(. as $name | ($inbound | index($name)) != null))
         | .[]' \
        "${archive_metadata}")" \
        || fail "the packaged metadata could not be read for its inbound edges."
    # Both sides being empty satisfies the comparison below, and a check that
    # passes having constrained nothing is the one thing "no wider, no narrower"
    # must not mean. This release is eight packages that depend on each other, so
    # an archive set stating no first-party edge is a set nothing patched and
    # nothing would have to.
    test -n "${required}" \
        || fail "the packaged metadata states no first-party edge, so an empty patch table would satisfy this check having constrained nothing."
    # 1 is the classified "no match", which is a patch table this check may
    # still judge. 2 is a reader that failed, and an empty answer from a broken
    # reader would agree with an empty required set.
    #
    # `${1}` is ripgrep's own capture-group reference, so it stays unexpanded.
    # shellcheck disable=SC2016
    rg_status -N -o -r '${1}' '^([a-zA-Z0-9_-]+) = \{ path = ' \
        -- "${workspace_root}/Cargo.toml" || read_status=$?
    written="${RG_OUTPUT}"
    case "${read_status}" in
        0 | 1) ;;
        *) unavailable "the generated workspace manifest could not be read for its patch table." ;;
    esac
    test "${written}" = "${required}" \
        || fail "the generated workspace patches [${written}] rather than the inbound edge set [${required}]."
}

# A patch Cargo never consulted means the requirement it was meant to redirect
# does not exist, so the graph below proves nothing about it.
#
# The search runs outside the `if` and its status is kept, for the reason
# `assert_patch_set_is_exact` keeps ripgrep's: inside the condition, "the patch
# table is clean" and "the matcher never ran" are one false branch, and the
# second of those is a transcript nobody read.
assert_no_unused_patch() {
    local read_status=0
    rg_status -N -q "was not used in the crate graph" -- "${archive_metadata}.err" || read_status=$?
    case "${read_status}" in
        0) fail "the generated workspace holds a patch that was not used in the crate graph." ;;
        1) ;;
        *) unavailable "the packaged metadata transcript could not be read for unused patches." ;;
    esac
}

# Every way the packaged graph can be wrong, refused before anything compiles.
assert_packaged_graph_shape() {
    local violations
    violations="$(jq -r \
        --argjson names "${release_order_json}" \
        --arg workspace "${workspace_root}" \
        --arg origin "${repository_root}" \
        --slurpfile staged "${staged_metadata}" \
        'def first_party: . as $candidate | ($names | index($candidate)) != null;
         ($staged[0].packages) as $stagedpackages
         | (.packages | map(select(.name | first_party))) as $members
         | ($members | map(.id)) as $ids
         | [
             (if ($members | length) != ($names | length)
              then "the archive workspace holds \($members | length) first-party members rather than \($names | length)"
              else empty end),
             (.packages[]
              | select(.manifest_path | startswith($origin + "/"))
              | "\(.name) resolves through the original checkout at \(.manifest_path)"),
             ($members[]
              | select((.manifest_path | startswith($workspace + "/")) | not)
              | "\(.name) resolves outside the archive workspace at \(.manifest_path)"),
             ($members[]
              | select(.source != null)
              | "\(.name) resolves through the registry rather than its archive"),
             ($members[] as $member
              | (($stagedpackages[] | select(.name == $member.name) | .version) // "absent") as $expected
              | select($member.version != $expected)
              | "\($member.name) carries version \($member.version) rather than the staged \($expected)"),
             ($members[] as $member
              | $member.dependencies[]
              | select(.name | first_party)
              | . as $edge
              | (($stagedpackages[]
                  | select(.name == $member.name)
                  | .dependencies[]
                  | select(.name == $edge.name)
                  | .req) // "absent") as $expected
              | select($edge.req != $expected)
              | "\($member.name) states requirement \($edge.req) for \($edge.name) rather than the staged \($expected)"),
             (.resolve.nodes[] as $node
              | select(($node.id as $id | $ids | index($id)) != null)
              | ($members[] | select(.id == $node.id) | .name) as $consumer
              | $node.deps[]
              | select(.name | first_party)
              | select((.pkg as $resolved | $ids | index($resolved)) == null)
              | "\($consumer) resolves its \(.name) edge through the registry rather than the archive member")
           ]
         | .[]' \
        "${archive_metadata}")" \
        || fail "the packaged metadata could not be read."
    test -z "${violations}" \
        || fail "the packaged graph is not releaseable:"$'\n'"${violations}"
}

# Lock, read, refuse, and only then compile.
verify_packaged_graph() {
    run_classified archive-lockfile cargo generate-lockfile \
        --manifest-path "${workspace_root}/Cargo.toml"
    capture_classified archive-metadata "${archive_metadata}" \
        cargo metadata --format-version 1 --locked \
        --manifest-path "${workspace_root}/Cargo.toml"
    assert_no_unused_patch
    assert_patch_set_is_exact
    assert_packaged_graph_shape
    run_classified archive-check cargo check --workspace --all-features --locked \
        --manifest-path "${workspace_root}/Cargo.toml"
}
