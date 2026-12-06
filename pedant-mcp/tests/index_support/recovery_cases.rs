//! What a poisoned index lock costs: one rebuild from disk, not every later call.
//!
//! A thread that panics while it holds the write lock poisons it, and the
//! index behind it may be half-updated. The next access drops that state,
//! rebuilds the index from the tree on disk, and clears the flag, so one panic
//! does not fail every tool call for the rest of the session.

use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::thread;

use pedant_mcp::index::{IndexError, WorkspaceIndex, read_index, write_index};
use pedant_types::Capability;

use crate::writable_fixture::copy_fixture_to_temp;

/// `lib-a/src/other.rs` without its `std::fs` read, the crate's only `FileRead`.
const UNREAD_OTHER: &str = "pub fn quiet() {}\n";

/// Poison `index` the way a panicking watcher callback does: panic while
/// holding the write guard.
fn poison(index: &Arc<RwLock<WorkspaceIndex>>) {
    let held = Arc::clone(index);
    let outcome = thread::spawn(move || {
        let _guard = held.write().expect("the lock is healthy before the panic");
        panic!("a panic while the index is held for writing");
    })
    .join();
    assert!(outcome.is_err(), "the poisoning thread must have panicked");
    assert!(index.is_poisoned(), "the panic must poison the lock");
}

/// A shared index over a writable `multi_crate` copy.
fn shared_index(root: &Path) -> Arc<RwLock<WorkspaceIndex>> {
    Arc::new(RwLock::new(WorkspaceIndex::build(root, None).unwrap()))
}

fn reads_files(index: &WorkspaceIndex) -> bool {
    index
        .crate_profile("lib-a")
        .is_some_and(|profile| profile.capabilities().contains(&Capability::FileRead))
}

#[test]
fn a_healthy_lock_is_read_as_it_stands() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let index = shared_index(tmp.path());
    fs::write(tmp.path().join("lib-a/src/other.rs"), UNREAD_OTHER).unwrap();

    let guard = read_index(&index).unwrap();
    assert!(
        reads_files(&guard),
        "no panic happened, so nothing is rebuilt and the cached FileRead stays"
    );
}

#[test]
fn a_poisoned_lock_is_rebuilt_from_disk_and_cleared() {
    for access in ["read", "write"] {
        let tmp = copy_fixture_to_temp("multi_crate");
        let index = shared_index(tmp.path());
        fs::write(tmp.path().join("lib-a/src/other.rs"), UNREAD_OTHER).unwrap();
        poison(&index);

        let rebuilt_without_file_read = match access {
            "read" => !reads_files(&read_index(&index).unwrap()),
            _ => !reads_files(&write_index(&index).unwrap()),
        };

        assert!(
            rebuilt_without_file_read,
            "{access}: the recovered index states the tree on disk, not the cache"
        );
        assert!(
            !index.is_poisoned(),
            "{access}: recovery clears the flag so later calls pay nothing"
        );
    }
}

#[test]
fn a_poisoned_lock_stays_poisoned_until_a_rebuild_succeeds() {
    let tmp = copy_fixture_to_temp("multi_crate");
    let index = shared_index(tmp.path());
    let manifest = tmp.path().join("Cargo.toml");
    let healthy = fs::read_to_string(&manifest).unwrap();
    fs::write(&manifest, "[workspace\n").unwrap();
    poison(&index);

    let refused = read_index(&index).map(|_| ());
    assert!(
        matches!(refused, Err(IndexError::Project { .. })),
        "a rebuild that cannot load the project is reported: {refused:?}"
    );
    assert!(
        index.is_poisoned(),
        "a failed rebuild leaves the flag, so the next access tries again"
    );

    fs::write(&manifest, healthy).unwrap();
    assert!(
        read_index(&index).is_ok(),
        "once the tree loads again, the next access recovers"
    );
    assert!(!index.is_poisoned(), "and the flag is cleared");
}
