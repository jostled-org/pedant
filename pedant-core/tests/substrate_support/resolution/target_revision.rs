//! A target identity names one target of one project revision. A revision is
//! more than the manifest bytes: Cargo discovers targets from the files beside
//! them, so adding one changes which target an index selects.

use pedant_core::resolution::rust::{CargoTargetKind, RustSnapshotError};

use crate::resolution::fixture::{self, FixtureFile};
use crate::resolution::views::{render_units, target_id};

/// One library and one automatically discovered binary.
const DISCOVERED_BINARY: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    ("repo/src/lib.rs", "pub fn app() {}\n"),
    ("repo/src/bin/tool.rs", "fn main() {}\n"),
];

/// An identity issued before a discovered target was added is stale. A
/// reloaded project refuses it, and never selects the target that took its
/// index.
#[test]
fn a_target_identity_issued_before_a_target_was_discovered_is_stale() {
    let tmp = fixture::build_repository(DISCOVERED_BINARY, false);
    let before = fixture::load_default(&tmp);
    let tool = target_id(&before, "app", CargoTargetKind::Binary, "tool");
    fixture::write_file(tmp.path(), "repo/src/bin/aa.rs", b"fn main() {}\n");
    let after = fixture::load_default(&tmp);

    let selected = after.target(tool).map(|target| target.name().to_owned());
    let outcome = after.snapshot_resolution(tool);
    let units = outcome
        .as_ref()
        .ok()
        .map(|snapshot| render_units(&after, snapshot));
    assert!(
        matches!(outcome, Err(RustSnapshotError::StaleTarget)),
        "the identity of `tool` must be stale after `aa` was added, but it selects \
         {selected:?} and snapshots the units {units:?}"
    );
    assert_eq!(
        selected, None,
        "the reloaded project selects no target through a stale identity"
    );
}

/// The revision covers the target inventory, not every file: a source that is
/// no target leaves an identity valid across a reload.
#[test]
fn a_target_identity_survives_a_reload_that_discovers_the_same_targets() {
    let tmp = fixture::build_repository(DISCOVERED_BINARY, false);
    let before = fixture::load_default(&tmp);
    let tool = target_id(&before, "app", CargoTargetKind::Binary, "tool");
    fixture::write_file(tmp.path(), "repo/src/util.rs", b"pub fn util() {}\n");
    let after = fixture::load_default(&tmp);

    assert_eq!(
        after.target(tool).map(|target| target.name().to_owned()),
        Some("tool".to_owned()),
        "a reload that discovers the same targets selects the same target"
    );
    let snapshot = after
        .snapshot_resolution(tool)
        .unwrap_or_else(|error| panic!("the identity is still current: {error}"));
    assert_eq!(
        render_units(&after, &snapshot),
        ["app|app|always", "app|tool|always"],
        "the identity still snapshots `tool`"
    );
}
