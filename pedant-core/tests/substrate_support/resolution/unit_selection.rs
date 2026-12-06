//! Unit and edge selection where Cargo reaches one dependency more than once:
//! one name declared in two dependency tables, and a development dependency
//! that depends back on the package under test.

use pedant_core::resolution::rust::{RustResolver, SourceClosureFailureKind};

use crate::resolution::fixture::{self, FixtureFile};
use crate::resolution::report_views::render_records;
use crate::resolution::views::{app_library, closure_kinds, render_edges, render_units};

/// One dependency declared both unconditionally and under `cfg(unix)`. Cargo
/// merges the two declarations, so the edge is active on every platform.
const REPEATED_DECLARATION: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
dual = { path = "crates/dual" }

[target.'cfg(unix)'.dependencies]
dual = { path = "crates/dual" }
"#,
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    (
        "repo/crates/dual/Cargo.toml",
        "[package]\nname = \"dual\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    ("repo/crates/dual/src/lib.rs", "pub fn dual() {}\n"),
];

/// One dependency declared only under two platform tables. Neither declaration
/// holds everywhere, so the edge is active when either platform's is.
const TWO_CONDITIONAL_DECLARATIONS: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[target.'cfg(windows)'.dependencies]
dual = { path = "crates/dual" }

[target.'cfg(unix)'.dependencies]
dual = { path = "crates/dual" }
"#,
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    (
        "repo/crates/dual/Cargo.toml",
        "[package]\nname = \"dual\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    ("repo/crates/dual/src/lib.rs", "pub fn dual() {}\n"),
];

/// A library with a development dependency that depends on the library
/// itself. Cargo accepts this: the test build of `app` links `helper`, and
/// `helper` links the ordinary `app` library.
const DEVELOPMENT_BACK_EDGE: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dev-dependencies]
helper = { path = "crates/helper" }
"#,
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    (
        "repo/crates/helper/Cargo.toml",
        r#"[package]
name = "helper"
version = "0.1.0"
edition = "2021"

[dependencies]
app = { path = "../.." }
"#,
    ),
    (
        "repo/crates/helper/src/lib.rs",
        "pub fn helper() {\n    app::app();\n}\n",
    ),
];

/// The same back edge declared as a normal dependency. Cargo refuses this
/// package graph: the library and the library `helper` links are one unit.
const NORMAL_BACK_EDGE: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
helper = { path = "crates/helper" }
"#,
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    (
        "repo/crates/helper/Cargo.toml",
        r#"[package]
name = "helper"
version = "0.1.0"
edition = "2021"

[dependencies]
app = { path = "../.." }
"#,
    ),
    ("repo/crates/helper/src/lib.rs", "pub fn helper() {}\n"),
];

/// An edge declared in two tables carries the disjunction of the two
/// declarations. One of them is unconditional, so the edge is too.
#[test]
fn an_edge_declared_in_two_dependency_tables_keeps_both_predicates() {
    let tmp = fixture::build_repository(REPEATED_DECLARATION, false);
    let project = fixture::load_default(&tmp);
    let snapshot = project
        .snapshot_resolution(app_library(&project))
        .expect("the fixture snapshots");
    assert_eq!(
        render_units(&project, &snapshot),
        ["app|app|always", "dual|dual|always"],
        "the unit an unconditional declaration reaches is always active"
    );
    assert_eq!(
        render_edges(&project, &snapshot),
        ["app|dual|dual|Normal|always"],
        "the edge keeps the unconditional declaration, not only the last table read"
    );
}

/// Two conditional declarations join as a disjunction, in one spelling
/// whatever order the tables were read in.
#[test]
fn an_edge_declared_in_two_conditional_tables_is_active_under_either() {
    let tmp = fixture::build_repository(TWO_CONDITIONAL_DECLARATIONS, false);
    let project = fixture::load_default(&tmp);
    let snapshot = project
        .snapshot_resolution(app_library(&project))
        .expect("the fixture snapshots");
    assert_eq!(
        render_units(&project, &snapshot),
        ["app|app|always", "dual|dual|any(cfg(unix), cfg(windows))"],
        "the unit is active under either platform"
    );
    assert_eq!(
        render_edges(&project, &snapshot),
        ["app|dual|dual|Normal|any(cfg(unix), cfg(windows))"],
        "the edge keeps both conditional declarations"
    );
}

/// A development dependency that depends back on its root library is not a
/// dependency cycle: Cargo builds it, so the snapshot selects it.
#[test]
fn a_development_dependency_on_the_root_library_is_not_a_cycle() {
    let tmp = fixture::build_repository(DEVELOPMENT_BACK_EDGE, false);
    let project = fixture::load_default(&tmp);
    let snapshot = project
        .snapshot_resolution(app_library(&project))
        .unwrap_or_else(|error| panic!("Cargo accepts a development back edge: {error}"));
    assert_eq!(
        render_units(&project, &snapshot),
        ["app|app|always", "helper|helper|cfg(test)"],
        "the root stays unconditional and the development dependency is test-only"
    );
    assert_eq!(
        render_edges(&project, &snapshot),
        [
            "app|helper|helper|Development|cfg(test)",
            "helper|app|app|Normal|always",
        ],
        "the development dependency links the root's ordinary library"
    );
    let resolution = RustResolver::resolve_syntactic(&snapshot)
        .unwrap_or_else(|error| panic!("Tier 1 resolves across the back edge: {error}"));
    assert_eq!(
        render_records(resolution.report()),
        ["app::app@crates/helper/src/lib.rs:1:4-1:12|Possible:app|ConditionalCompilation"],
        "the test-only dependency's call reaches the root library, no more than possibly"
    );
}

/// The exception is the root's test build only: a normal dependency that
/// depends back on its root library is still a typed cycle.
#[test]
fn a_normal_dependency_on_the_root_library_is_a_cycle() {
    let tmp = fixture::build_repository(NORMAL_BACK_EDGE, false);
    let project = fixture::load_default(&tmp);
    let error = project
        .snapshot_resolution(app_library(&project))
        .expect_err("a normal back edge repeats the root library");
    assert_eq!(
        closure_kinds(&error),
        [SourceClosureFailureKind::DependencyCycle],
        "the root library linked back through a normal edge is one unit twice: {error}"
    );
}
