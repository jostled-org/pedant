//! What indexing does with a directory it cannot read.
//!
//! One unreadable directory costs its own contents and no more: the index is
//! built from everything else, keeps serving, and records the directory as a
//! degraded path with the error, where `audit_crate` reports it.
//!
//! The directory is made unreadable by depth rather than by permissions:
//! mode bits do not bind a privileged user, but a path longer than the
//! platform allows fails for every user. The chain is built where it fits and
//! then renamed under a longer prefix, which a rename allows because it names
//! only the chain's top.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use pedant_mcp::index::{PlanScope, WorkspaceIndex};

use crate::writable_fixture::copy_fixture_to_temp;

/// One level of the chain: long, so few levels reach the limit.
const SEGMENT_LENGTH: usize = 200;

/// More levels than any platform's path limit allows at [`SEGMENT_LENGTH`].
const MAX_LEVELS: usize = 512;

/// Build a directory chain under `staging` until the platform refuses the
/// next level, and return the chain's levels below `staging`.
fn deepest_creatable_chain(staging: &Path) -> PathBuf {
    let segment = "d".repeat(SEGMENT_LENGTH);
    let mut chain = PathBuf::new();
    for _ in 0..MAX_LEVELS {
        let next = chain.join(&segment);
        match fs::create_dir(staging.join(&next)) {
            Ok(()) => chain = next,
            Err(error) if error.kind() == ErrorKind::InvalidFilename => return chain,
            Err(error) => panic!("unexpected failure building the chain: {error}"),
        }
    }
    panic!("the platform accepted {MAX_LEVELS} levels without a path limit");
}

/// Put a chain inside `lib-a/scripts` whose deepest level is past the path
/// limit, and return the directory the chain hangs from.
fn bury_beyond_the_path_limit(workspace: &Path) -> PathBuf {
    let staging = workspace.join("s");
    fs::create_dir(&staging).unwrap();
    let chain = deepest_creatable_chain(&staging);
    assert!(
        chain.components().count() > 1,
        "the chain needs depth to carry past the limit"
    );
    let buried = workspace
        .join("lib-a/scripts")
        .join("p".repeat(SEGMENT_LENGTH));
    fs::rename(&staging, &buried).unwrap();
    buried
}

#[test]
fn an_unreadable_directory_is_degraded_and_the_rest_is_served() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let buried = bury_beyond_the_path_limit(tmp.path());

    let index = WorkspaceIndex::build(tmp.path(), None)
        .expect("one unreadable directory does not fail the index");

    let script = tmp.path().join("lib-a/scripts/fetch_data.py");
    assert!(
        index.file_result(&script.to_string_lossy()).is_some(),
        "a readable file beside the unreadable directory is still indexed"
    );
    let degraded: Box<[(String, String)]> = index
        .crate_degraded_files("lib-a")
        .expect("lib-a is indexed")
        .map(|(path, error)| (path.to_owned(), error.to_owned()))
        .collect();
    assert!(
        !degraded.is_empty()
            && degraded.iter().all(|(path, error)| {
                Path::new(path).starts_with(&buried) && error.starts_with("failed to walk")
            }),
        "the unreadable directory is degraded, with the walk's error: {degraded:?}"
    );

    let plan = index.watch_plan(PlanScope::Workspace);
    assert!(
        !plan.unreadable.is_empty()
            && plan
                .unreadable
                .iter()
                .all(|unreadable| unreadable.path.starts_with(&buried)),
        "the watch plan skips the same directory and says so: {:?}",
        plan.unreadable
    );
    assert!(
        !plan.targets.is_empty(),
        "and still plans every other directory"
    );
}

/// A directory that is gone by the time it is planned is not unreadable:
/// nothing in it is missing from the index, and a mark on it would outlive the
/// report that it went.
#[test]
fn a_directory_gone_before_it_is_planned_is_not_unreadable() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let index = WorkspaceIndex::build(tmp.path(), None).expect("the fixture indexes");
    let gone = tmp.path().join("lib-a/scripts/gone");

    let plan = index.watch_plan(PlanScope::NewDirectory(&gone));
    assert!(
        plan.unreadable.is_empty() && plan.targets.is_empty() && plan.files.is_empty(),
        "a gone directory is planned nothing: {:?}",
        (plan.unreadable, plan.targets, plan.files)
    );
}
