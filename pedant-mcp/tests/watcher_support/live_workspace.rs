//! A live watcher over a project fixture, and the moves that change its
//! workspace: a directory or file built outside the watched tree and renamed
//! in, a directory moved out, and an edit in place. Each wait reads the index,
//! never the watcher's internal state.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use pedant_mcp::index::WorkspaceIndex;
use pedant_mcp::watcher::{IndexWatcher, start_watcher};
use pedant_types::Capability;

use crate::guard::WatcherGuard;
use crate::project_fixture;

/// A script with no capability.
pub(crate) const QUIET_SCRIPT: &str = "print('quiet')\n";

/// The same script after an edit that gives it network access.
pub(crate) const NETWORK_SCRIPT: &str =
    "import socket\nsocket.create_connection((\"127.0.0.1\", 0))\n";

/// Bytes no reader accepts as text, so the index marks the file degraded.
pub(crate) const NOT_UTF8: &[u8] = b"\xff\xfe\n";

/// The directory the cases on deletion and moving place in the root, and the
/// script it arrives with.
pub(crate) const TOOLS: (&str, &str, &str) = ("tools", "gen.py", QUIET_SCRIPT);

/// Whether the indexed result for `key` holds a finding of `capability`.
pub(crate) fn holds(index: &WorkspaceIndex, key: &str, capability: Capability) -> bool {
    index.file_result(key).is_some_and(|result| {
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|finding| finding.capability == capability)
    })
}

/// A staging directory beside the workspace, outside every watch.
pub(crate) fn stage_outside(guard_root: &Path) -> Result<tempfile::TempDir, Box<str>> {
    let outside = guard_root
        .parent()
        .ok_or_else(|| Box::<str>::from("the workspace root has a parent"))?;
    tempfile::tempdir_in(outside)
        .map_err(|source| Box::<str>::from(format!("failed to stage: {source}")))
}

/// A directory built outside the watched tree, ready to be renamed into it.
pub(crate) struct Staged {
    /// Holds the staging directory until the rename.
    pub(crate) staging: tempfile::TempDir,
    /// The built directory inside the staging directory.
    pub(crate) built: PathBuf,
}

/// Build `directory` holding `file` outside the watched tree.
pub(crate) fn stage_directory(
    guard_root: &Path,
    (directory, file, contents): (&str, &str, &str),
) -> Result<Staged, Box<str>> {
    let staging = stage_outside(guard_root)?;
    let built = staging.path().join("staged");
    fs::create_dir(&built)
        .and_then(|()| fs::write(built.join(file), contents))
        .map_err(|source| Box::<str>::from(format!("failed to stage {directory}: {source}")))?;
    Ok(Staged { staging, built })
}

/// Rename a staged directory into the root as `directory`.
pub(crate) fn rename_in(
    guard_root: &Path,
    staged: Staged,
    directory: &str,
) -> Result<(), Box<str>> {
    let renamed = fs::rename(&staged.built, guard_root.join(directory))
        .map_err(|source| Box::<str>::from(format!("failed to place {directory}: {source}")));
    drop(staged.staging);
    renamed
}

/// Build `directory` holding `file` outside the watched tree and rename it in,
/// so the one event the watcher sees already carries the file.
pub(crate) fn place_directory(
    guard_root: &Path,
    entry: (&str, &str, &str),
) -> Result<(), Box<str>> {
    rename_in(guard_root, stage_directory(guard_root, entry)?, entry.0)
}

/// Write `file` outside the watched tree and rename it into the root.
pub(crate) fn place_file(guard_root: &Path, file: &str, contents: &[u8]) -> Result<(), Box<str>> {
    let staging = stage_outside(guard_root)?;
    let staged = staging.path().join("staged");
    fs::write(&staged, contents)
        .and_then(|()| fs::rename(&staged, guard_root.join(file)))
        .map_err(|source| Box::<str>::from(format!("failed to place {file}: {source}")))
}

/// Rename `directory` out of the watched tree, into a staging directory the
/// caller holds.
///
/// The caller keeps the moved directory until it has asserted. Deleting it
/// sooner would raise a removal for each file inside it, and inotify reports
/// those under the paths they had before the move, which would drop them from
/// the index whether or not the move itself was seen.
pub(crate) fn move_out(guard_root: &Path, directory: &str) -> Result<tempfile::TempDir, Box<str>> {
    let staging = stage_outside(guard_root)?;
    fs::rename(guard_root.join(directory), staging.path().join("moved"))
        .map_err(|source| Box::<str>::from(format!("failed to move {directory} out: {source}")))?;
    Ok(staging)
}

/// Rewrite `relative` below the root.
pub(crate) fn edit(guard_root: &Path, relative: &str, contents: &str) -> Result<(), Box<str>> {
    fs::write(guard_root.join(relative), contents)
        .map_err(|source| Box::<str>::from(format!("failed to edit {relative}: {source}")))
}

/// The index key of `relative` below the root.
pub(crate) fn key_of(guard_root: &Path, relative: &str) -> String {
    guard_root.join(relative).to_string_lossy().into_owned()
}

/// Edit a source the watcher has held since it started, and wait for it.
///
/// On kqueue the backend registers a new directory's watch after the drain
/// that reported it; seeing a later edit proves that drain is over.
pub(crate) fn prove_drain_finished<W>(
    guard: &WatcherGuard<W>,
    (content, capability): (&str, Capability),
) -> Result<(), Box<str>> {
    let key = key_of(guard.root(), "src/lib.rs");
    edit(guard.root(), "src/lib.rs", content)?;
    guard.wait_for("the edit to src/lib.rs is indexed", |index| {
        holds(index, &key, capability)
    })
}

/// Wait until the index holds a result for `key`.
pub(crate) fn wait_indexed<W>(
    guard: &WatcherGuard<W>,
    what: &str,
    key: &str,
) -> Result<(), Box<str>> {
    guard.wait_for(&format!("{what} is indexed"), |index| {
        index.file_result(key).is_some()
    })
}

/// Wait until the index holds no result for `key`.
pub(crate) fn wait_dropped<W>(
    guard: &WatcherGuard<W>,
    what: &str,
    key: &str,
) -> Result<(), Box<str>> {
    guard.wait_for(&format!("{what} is dropped"), |index| {
        index.file_result(key).is_none()
    })
}

/// Edit `relative` to `contents` and wait for `capability` in its result.
pub(crate) fn edit_and_wait<W>(
    guard: &WatcherGuard<W>,
    relative: &str,
    (contents, capability): (&str, Capability),
) -> Result<(), Box<str>> {
    let key = key_of(guard.root(), relative);
    edit(guard.root(), relative, contents)?;
    guard.wait_for(&format!("the edit to {relative} is indexed"), |index| {
        holds(index, &key, capability)
    })
}

/// A live watcher over `workspace`.
pub(crate) fn started_on(workspace: tempfile::TempDir) -> WatcherGuard<IndexWatcher> {
    let root = workspace.path().canonicalize().unwrap();
    let index = Arc::new(RwLock::new(WorkspaceIndex::build(&root, None).unwrap()));
    let watcher = start_watcher(&index).unwrap();
    WatcherGuard::adopt(workspace, root, index, watcher)
}

/// Run `observe` against a started watcher, tear it down, then assert.
pub(crate) fn check(observe: fn(&WatcherGuard<IndexWatcher>) -> Result<(), Box<str>>, claim: &str) {
    check_on(project_fixture::build_project_workspace(), observe, claim);
}

/// [`check`] over `workspace` rather than the project fixture.
pub(crate) fn check_on(
    workspace: tempfile::TempDir,
    observe: fn(&WatcherGuard<IndexWatcher>) -> Result<(), Box<str>>,
    claim: &str,
) {
    let guard = started_on(workspace);
    let outcome = observe(&guard);
    let teardown = guard.shut_down();

    outcome.expect(claim);
    teardown.expect("the watcher must release the index before the workspace drops");
}
