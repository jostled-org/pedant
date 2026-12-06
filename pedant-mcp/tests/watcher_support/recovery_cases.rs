//! What the watcher does after a panic.
//!
//! The notify backend runs the callback on its own thread and does not catch
//! a panic. An uncaught one would end that thread, so no later change would
//! ever reach the index, and the lock it held would stay poisoned. The
//! callback therefore contains every panic, and the next access to a poisoned
//! lock rebuilds the index from disk and clears the flag.

use std::fs;
use std::panic;
use std::path::Path;
use std::sync::{Arc, RwLock, mpsc};
use std::thread;

use pedant_mcp::index::WorkspaceIndex;
use pedant_mcp::watcher::{BackendHealth, WatcherError, contain_panic, start_watcher};
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::writable_fixture::copy_fixture_to_temp;
use crate::{EDITED_SOURCE, WATCH_ESTABLISH};

/// The message `contain_panic` reports for one panicking closure.
fn contained_message(work: impl FnOnce()) -> Result<Box<str>, Box<str>> {
    match contain_panic(work) {
        Err(WatcherError::Panicked { message }) => Ok(message),
        other => Err(format!("expected a contained panic, got {other:?}").into()),
    }
}

#[test]
fn contain_panic_reports_each_panic_payload_and_passes_a_clean_run() {
    assert!(
        contain_panic(|| ()).is_ok(),
        "a run that does not panic is Ok"
    );

    let detail = "the event path";
    let rows = [
        (
            contained_message(|| panic!("a literal message")),
            "a literal message",
        ),
        (
            contained_message(|| panic!("a formatted message: {detail}")),
            "a formatted message: the event path",
        ),
        (
            contained_message(|| panic::panic_any(7_u8)),
            "a panic with a non-text payload",
        ),
    ];
    for (contained, expected) in rows {
        assert_eq!(contained.as_deref(), Ok(expected));
    }
}

/// Poison the lock, then edit a source the watcher has held since it started,
/// and require the watcher to recover the lock and index the edit.
fn observe_recovery<W>(guard: &WatcherGuard<W>) -> Result<(), Box<str>> {
    thread::sleep(WATCH_ESTABLISH);
    guard.poison_index()?;

    let other = guard.root().join("lib-a/src/other.rs");
    fs::write(&other, EDITED_SOURCE).map_err(|source| {
        Box::<str>::from(format!("failed to edit {}: {source}", other.display()))
    })?;

    guard.wait_for_recovery("the watcher recovers the lock on its next event")?;
    guard.wait_for(
        "the edit after the poison reaches the crate profile",
        |index| {
            index
                .crate_profile("lib-a")
                .is_some_and(|profile| profile.capabilities().contains(&Capability::ProcessExec))
        },
    )
}

#[test]
fn watcher_recovers_a_poisoned_index_and_keeps_reindexing() {
    let workspace = copy_fixture_to_temp("multi_crate");
    let root = workspace.path().canonicalize().unwrap();
    let index = Arc::new(RwLock::new(WorkspaceIndex::build(&root, None).unwrap()));
    let watcher = start_watcher(&index).unwrap();
    let guard = WatcherGuard::adopt(workspace, root, index, watcher);

    let outcome = observe_recovery(&guard);
    let teardown = guard.shut_down();

    outcome.expect("a poisoned lock must not stop the watcher");
    teardown.expect("the watcher must release the index before the workspace drops");
}

#[test]
fn backend_health_records_a_thread_that_unwound_and_only_that() {
    let (sender, receiver) = mpsc::channel();
    let (health, sentinel) = BackendHealth::with_sentinel(sender);
    drop(sentinel);
    assert!(
        !health.stopped(),
        "a sentinel dropped on a normal shutdown reports a healthy backend"
    );

    let (sender, receiver_of_dead) = mpsc::channel();
    let (health, sentinel) = BackendHealth::with_sentinel(sender);
    let outcome = thread::spawn(move || {
        let held = sentinel;
        panic!("notify's event loop failed while holding {held:?}");
    })
    .join();
    assert!(outcome.is_err(), "the backend thread must have panicked");
    assert!(
        health.stopped(),
        "a sentinel dropped while its thread unwinds reports the backend dead"
    );
    drop((receiver, receiver_of_dead));
}

#[test]
fn announcing_to_a_stopped_new_directory_thread_does_not_panic() {
    let (sender, receiver) = mpsc::channel();
    let (health, sentinel) = BackendHealth::with_sentinel(sender);
    drop(receiver);
    let announced = contain_panic(|| sentinel.announce(Path::new("/nowhere")));
    assert!(announced.is_ok(), "the failure is reported, not raised");
    assert!(!health.stopped(), "and the backend itself is still healthy");
}
