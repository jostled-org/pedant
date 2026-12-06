//! Manifests the loader reaches through a link, or through a path that leaves
//! the root.
//!
//! Absence is a directory that holds no `Cargo.toml`. A `Cargo.toml` that
//! loops, or a link on the way to it that resolves to nothing, is an entry the
//! tree holds and cannot resolve, so the load reports it rather than drop a
//! member or turn an in-root dependency external. A path dependency outside
//! the root is external whatever its manifest holds, so a fault there cannot
//! fail the load.

use std::os::unix::fs::symlink;

use pedant_core::resolution::rust::{ResolutionLimits, RustProject, RustProjectError};

use crate::resolution::fixture::{self, FixtureFile};
use crate::resolution::project::render_dependencies;

/// A workspace whose glob matches two member directories. Each case gives the
/// second one a `Cargo.toml` that cannot be resolved.
const BROKEN_MEMBER: &[FixtureFile] = &[
    ("repo/Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
    (
        "repo/crates/good/Cargo.toml",
        "[package]\nname = \"good\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    ("repo/crates/good/src/lib.rs", "pub fn good() {}\n"),
    ("repo/crates/broken/src/lib.rs", "pub fn broken() {}\n"),
];

/// A package with one path dependency outside the repository root. The case
/// links that directory's `Cargo.toml` to itself.
const OUT_OF_ROOT_DEPENDENCY: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next = { path = \"../outside\" }\n",
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    ("outside/src/lib.rs", "pub fn ext() {}\n"),
];

/// A package with one in-root path dependency, `crates/dep`, which each case
/// creates as a link. `crates/real` holds sources and no manifest.
const LINKED_DEPENDENCY: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep = { path = \"crates/dep\" }\n",
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    ("repo/crates/real/src/lib.rs", "pub fn dep() {}\n"),
];

/// Build `files`, create each `(target, link)` pair (fixture-relative), and
/// load the repository.
fn load_with_links(
    files: &[FixtureFile],
    links: &[(&str, &str)],
) -> (tempfile::TempDir, Result<RustProject, RustProjectError>) {
    let tmp = fixture::build_repository(files, false);
    for (target, link) in links {
        symlink(tmp.path().join(target), tmp.path().join(link))
            .unwrap_or_else(|error| panic!("the fixture can link {link} to {target}: {error}"));
    }
    let loaded = fixture::load_project(&tmp, ResolutionLimits::default());
    (tmp, loaded)
}

/// What a load that should have failed kept: its members and its edges.
fn kept(loaded: &Result<RustProject, RustProjectError>) -> Option<(Vec<String>, Vec<String>)> {
    loaded.as_ref().ok().map(|project| {
        let members = project
            .workspace_members()
            .map(|package| package.name().to_owned())
            .collect();
        (members, render_dependencies(project))
    })
}

/// Require a `ManifestRead` refusal naming the manifest at `suffix`.
fn assert_manifest_reported(loaded: &Result<RustProject, RustProjectError>, suffix: &str) {
    assert!(
        matches!(loaded, Err(RustProjectError::ManifestRead { path, .. }) if path.ends_with(suffix)),
        "the manifest at {suffix} must be reported, but the load failed with {:?} or kept {:?}",
        loaded.as_ref().err().map(ToString::to_string),
        kept(loaded)
    );
}

/// Require a load that keeps `crates/dep` as an external dependency.
fn assert_external(loaded: Result<RustProject, RustProjectError>, edge: &str) {
    let project = loaded.unwrap_or_else(|error| panic!("the load must succeed: {error}"));
    assert_eq!(
        render_dependencies(&project),
        [edge],
        "the dependency is external"
    );
}

/// A member manifest linked to itself loops, and the load reports it rather
/// than drop the member.
#[test]
fn a_member_manifest_that_loops_is_reported() {
    let manifest = "repo/crates/broken/Cargo.toml";
    let (_tmp, loaded) = load_with_links(BROKEN_MEMBER, &[(manifest, manifest)]);
    assert_manifest_reported(&loaded, "crates/broken/Cargo.toml");
}

/// A member manifest linked to nothing is a broken entry, not a directory
/// that holds no manifest.
#[test]
fn a_member_manifest_that_dangles_is_reported() {
    let (_tmp, loaded) = load_with_links(
        BROKEN_MEMBER,
        &[(
            "repo/crates/broken/missing.toml",
            "repo/crates/broken/Cargo.toml",
        )],
    );
    assert_manifest_reported(&loaded, "crates/broken/Cargo.toml");
}

/// An in-root dependency whose `Cargo.toml` links to nothing is reported, not
/// read as a directory with no manifest, which would make it external.
#[test]
fn a_dependency_manifest_that_dangles_is_reported() {
    let (_tmp, loaded) = load_with_links(
        LINKED_DEPENDENCY,
        &[
            ("repo/crates/real", "repo/crates/dep"),
            (
                "repo/crates/real/missing.toml",
                "repo/crates/real/Cargo.toml",
            ),
        ],
    );
    assert_manifest_reported(&loaded, "crates/dep/Cargo.toml");
}

/// A dependency directory that is itself a link to nothing is reported too:
/// the dangling entry sits on the way to the manifest, not at its end.
#[test]
fn a_dependency_directory_that_dangles_is_reported() {
    let (_tmp, loaded) = load_with_links(
        LINKED_DEPENDENCY,
        &[("repo/crates/gone", "repo/crates/dep")],
    );
    assert_manifest_reported(&loaded, "crates/dep/Cargo.toml");
}

/// A link that resolves to a directory holding no manifest is absence, as the
/// directory itself would be.
#[test]
fn a_dependency_linked_to_a_directory_without_a_manifest_is_external() {
    let (_tmp, loaded) = load_with_links(
        LINKED_DEPENDENCY,
        &[("repo/crates/real", "repo/crates/dep")],
    );
    assert_external(loaded, "app|Normal|dep|always|-");
}

/// A path dependency outside the root is external. The load does not resolve
/// its manifest, so a fault there cannot fail the load.
#[test]
fn an_unresolvable_out_of_root_dependency_stays_external() {
    let manifest = "outside/Cargo.toml";
    let (_tmp, loaded) = load_with_links(OUT_OF_ROOT_DEPENDENCY, &[(manifest, manifest)]);
    assert_external(loaded, "app|Normal|ext|always|-");
}
