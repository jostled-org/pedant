//! One package directory's three compilation contexts, and the single store
//! entry a file shared by two of them keeps.
//!
//! Go compiles a directory's non-test files, its same-package `_test.go` files
//! together with those non-test files, and its `_test.go` files declaring the
//! external test package, as three separate contexts. The snapshot states all
//! three, and the file two of them instantiate is still read, parsed, and
//! stored once.

#[cfg(unix)]
use pedant_core::resolution::go::{GoProject, GoResolutionLimits, GoSnapshotError};

#[cfg(unix)]
use crate::resolution::fixture::{build_repository, repository_root};
use crate::resolution::go::fixture::snapshot_default;
use crate::resolution::go::snapshot_fixtures::PACKAGE_CONTEXTS;
use crate::resolution::go::snapshot_views::{source_facts, source_paths, units};
use crate::resolution::go::views::borrowed;

/// Every package unit [`PACKAGE_CONTEXTS`] states.
const CONTEXT_UNITS: &[&str] = &[
    "example.com/app|production|example.com/app|app||app.go",
    "example.com/app|internal_test|example.com/app|app||app.go,app_test.go",
    "example.com/app|external_test|example.com/app|app_test||api_test.go",
    "example.com/app|production|example.com/app/util|util|util|util/util.go",
];

/// Every distinct source [`PACKAGE_CONTEXTS`] stores, in snapshot order.
const CONTEXT_SOURCES: &[&str] = &["api_test.go", "app.go", "app_test.go", "util/util.go"];

/// The fact inventory each stored source retains.
const CONTEXT_FACTS: &[&str] = &[
    "api_test.go|app_test|Function:drive|example.com/app",
    "app.go|app|Function:Run|",
    "app_test.go|app|Function:probe|",
    "util/util.go|util|Function:Name|",
];

/// 4.T2 (Invariant 11): a file shared by two package contexts keeps one store
/// entry and one fact inventory while both contexts instantiate it.
#[test]
fn go_shared_source_has_one_store_entry_and_two_unit_instances() {
    let (tree, snapshot) = snapshot_default(PACKAGE_CONTEXTS);

    assert_eq!(
        &*borrowed(&units(&snapshot)),
        CONTEXT_UNITS,
        "one directory states its production, internal-test, and external-test contexts"
    );
    assert_eq!(
        &*borrowed(&source_paths(&snapshot)),
        CONTEXT_SOURCES,
        "the shared source has exactly one store entry"
    );
    assert_eq!(
        &*borrowed(&source_facts(&snapshot)),
        CONTEXT_FACTS,
        "every stored source retains its own fact inventory"
    );

    let shared = snapshot
        .source("app.go")
        .expect("the shared source is stored under its repository-relative path");
    assert_eq!(
        shared.facts().package_name(),
        Some("app"),
        "the stored inventory is the shared source's own"
    );

    let instances: Box<[&str]> = snapshot
        .units()
        .iter()
        .filter(|unit| unit.sources().iter().any(|path| &**path == "app.go"))
        .map(|unit| unit.context().token())
        .collect();
    assert_eq!(
        &*instances,
        ["production", "internal_test"],
        "two distinct units instantiate the one stored source"
    );

    let identities: Box<[_]> = snapshot.units().iter().map(|unit| unit.id()).collect();
    let mut distinct = identities.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        identities.len(),
        "every package context has its own unit identity"
    );
    for id in identities.iter() {
        assert!(
            snapshot.unit(*id).is_some(),
            "a snapshot answers for every identity it issued"
        );
    }

    drop(tree);
}

/// A `.go` link the filesystem resolves to nothing is an entry the package
/// holds and cannot read, so the snapshot reports it rather than build the
/// package from its other sources as if the link were never there.
#[cfg(unix)]
#[test]
fn go_package_discovery_reports_a_dangling_source_link() {
    let tree = build_repository(
        &[
            ("repo/go.mod", "module example.com/dangling\n\ngo 1.22\n"),
            ("repo/main.go", "package main\n"),
        ],
        false,
    );
    let root = repository_root(&tree);
    std::os::unix::fs::symlink(root.join("missing.go"), root.join("gone.go"))
        .expect("the fixture can link to a missing file");
    let project = GoProject::load(&root, GoResolutionLimits::default())
        .unwrap_or_else(|error| panic!("the fixture should load: {error}"));
    let outcome = project.snapshot_resolution();
    assert!(
        matches!(
            &outcome,
            Err(GoSnapshotError::PathRead { path, .. }) if path.ends_with("gone.go")
        ),
        "the dangling link must be reported, but the snapshot gave {:?}",
        outcome
            .as_ref()
            .map(source_paths)
            .map_err(ToString::to_string)
    );
    drop(tree);
}

/// Links in a package directory that no build reads, each resolving to
/// nothing or to a loop: a non-source file name, a would-be directory, and a
/// link to itself. Go compiles none of them and walks none of them.
#[cfg(unix)]
const UNREAD_LINKS: &[(&str, &str)] = &[
    ("NOTES", "missing-notes.txt"),
    ("cache", "missing-directory"),
    ("loop.txt", "loop.txt"),
];

/// A broken link the build never reads does not refuse the snapshot: only a
/// source name, a directory, or a `go.mod` is an entry the snapshot reads.
#[cfg(unix)]
#[test]
fn go_package_discovery_ignores_a_broken_link_no_build_reads() {
    let tree = build_repository(
        &[
            ("repo/go.mod", "module example.com/unread\n\ngo 1.22\n"),
            ("repo/main.go", "package main\n"),
        ],
        false,
    );
    let root = repository_root(&tree);
    for (link, target) in UNREAD_LINKS {
        std::os::unix::fs::symlink(root.join(target), root.join(link))
            .expect("the fixture can link to a missing entry");
    }
    let project = GoProject::load(&root, GoResolutionLimits::default())
        .unwrap_or_else(|error| panic!("the fixture should load: {error}"));
    let snapshot = project
        .snapshot_resolution()
        .unwrap_or_else(|error| panic!("an unread broken link must not refuse: {error}"));
    assert_eq!(
        &*source_paths(&snapshot),
        [Box::<str>::from("main.go")],
        "the package holds its one source and nothing a broken link named"
    );
    drop(tree);
}

/// A main module with a replaced module, an independent nested module, a
/// nested module inside a nested module, and a `go.mod` in a tree Go never
/// walks.
const BOUNDED_MODULES: &[crate::resolution::fixture::FixtureFile] = &[
    (
        "repo/go.mod",
        "module example.com/root\n\ngo 1.22\n\nrequire example.com/lib v1.0.0\n\nreplace example.com/lib => ./lib\n",
    ),
    ("repo/main.go", "package main\n"),
    ("repo/lib/go.mod", "module example.com/lib\n"),
    ("repo/lib/lib.go", "package lib\n"),
    ("repo/sub/go.mod", "module example.com/sub\n"),
    ("repo/sub/sub.go", "package sub\n"),
    ("repo/sub/deeper/go.mod", "module example.com/deeper\n"),
    (
        "repo/testdata/fixture/go.mod",
        "module example.com/fixture\n",
    ),
    ("repo/inner/inner.go", "package inner\n"),
];

/// Every module boundary a walk stopped at: the replaced module and the
/// independent one, each once. A boundary beneath another module's boundary is
/// never reached, and a reserved tree is never entered.
#[test]
fn go_snapshot_states_the_module_boundaries_its_walk_stopped_at() {
    let (tree, snapshot) = snapshot_default(BOUNDED_MODULES);
    let boundaries: Box<[&str]> = snapshot
        .module_boundaries()
        .iter()
        .map(|boundary| &**boundary)
        .collect();
    assert_eq!(
        &*boundaries,
        ["lib", "sub"],
        "the walks stop at each directory holding its own go.mod they reach"
    );
    assert_eq!(
        &*source_paths(&snapshot),
        ["inner/inner.go", "lib/lib.go", "main.go"].map(Box::<str>::from),
        "no source beyond a boundary belongs to the module above it"
    );
    drop(tree);
}
