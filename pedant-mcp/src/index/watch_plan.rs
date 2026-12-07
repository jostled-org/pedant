//! The registrations that let a watcher see every change to an indexed file.
//!
//! A recursive watch on a crate root would also cover `target/` and
//! `node_modules/`, and the kqueue backend opens a descriptor for every file a
//! recursive watch covers. So the plan watches whole subtrees only where every
//! directory below is part of the crate, and watches the other directories one
//! level at a time.
//!
//! A directory watched one level at a time is not enough on its own for every
//! backend. kqueue reports a write to a file only through a watch on that file,
//! so the plan names each indexed file in such a directory as well, and the
//! watcher registers those only where the backend needs them: inotify and
//! Windows report the same write through the directory, and a second watch
//! would report it twice.
//!
//! A file watch alone is not enough either: an editor that saves by renaming a
//! new file over the old one ends the watch held on the old inode. The
//! directory watch sees the rename.
//!
//! A directory watched one level at a time does not cover a subdirectory
//! created later. The watcher plans each new directory when it appears, with
//! [`plan_new_directory`], and each new file it finds, with
//! [`plan_new_files`].

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::layout::{CrateLayout, is_excluded_directory};
use super::{IndexError, Unreadable};

/// One registration the watcher makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchTarget {
    /// A directory and every directory below it, including ones created later.
    Tree(PathBuf),
    /// A directory's own entries. A subdirectory created later is not covered
    /// until the watcher plans it as a new directory.
    Directory(PathBuf),
    /// One indexed file inside a [`WatchTarget::Directory`]. Only a backend
    /// that reports a file's writes through that file's own watch (kqueue)
    /// needs it; the others report them through the directory.
    File(PathBuf),
}

/// What a plan covers, and what it could not read.
#[derive(Debug, Default)]
pub struct WatchPlan {
    /// The registrations, in the order they were planned.
    pub targets: Vec<WatchTarget>,
    /// Every indexed file inside the area the plan covers.
    pub files: Vec<PathBuf>,
    /// Directories the plan could not read, and so does not watch.
    pub unreadable: Vec<Unreadable>,
}

/// The registrations that cover every file the crates in `layouts` hold, and
/// each directory between `workspace_root` and a crate's root that no crate
/// holds.
///
/// Such a directory, like the root of a workspace with no package of its own,
/// holds no indexed file. It is watched one level at a time so a member that
/// is deleted and comes back, or is replaced, is reported.
pub(super) fn plan<'a>(
    layouts: impl Iterator<Item = &'a CrateLayout>,
    workspace_root: &Path,
) -> WatchPlan {
    let layouts: Vec<&CrateLayout> = layouts.collect();
    let mut plan = WatchPlan::default();
    for layout in &layouts {
        plan_root(layout, layout.root(), &mut plan);
        plan_outlying_build_script(layout, &mut plan.targets);
    }
    plan.targets.extend(
        unheld_ancestors(&layouts, workspace_root)
            .into_iter()
            .map(WatchTarget::Directory),
    );
    plan
}

/// Each directory at or below `workspace_root` that contains a crate's root
/// and that no crate holds.
fn unheld_ancestors(layouts: &[&CrateLayout], workspace_root: &Path) -> BTreeSet<PathBuf> {
    layouts
        .iter()
        .flat_map(|layout| layout.root().ancestors().skip(1))
        .filter(|ancestor| ancestor.starts_with(workspace_root))
        .filter(|ancestor| {
            !layouts
                .iter()
                .any(|layout| layout.holds_directory(ancestor))
        })
        .map(Path::to_path_buf)
        .collect()
}

/// The registrations that cover one directory created after the watch began,
/// planned for the deepest crate whose own directory it is. A directory no
/// crate holds, such as a new `target/`, gets none.
pub(super) fn plan_new_directory<'a>(
    layouts: impl Iterator<Item = &'a CrateLayout>,
    directory: &Path,
) -> WatchPlan {
    let mut plan = WatchPlan::default();
    let owner = layouts
        .filter(|layout| layout.holds_directory(directory))
        .max_by_key(|layout| layout.root().components().count());
    if let Some(layout) = owner {
        plan_root(layout, directory, &mut plan);
    }
    plan
}

/// A watch for each of `files` that a crate in `layouts` gives a role. A file
/// no crate holds, such as one in `target/`, gets none: a change to it
/// matters to no result.
pub(super) fn plan_new_files<'a>(
    layouts: impl Iterator<Item = &'a CrateLayout>,
    files: &[PathBuf],
) -> WatchPlan {
    let layouts: Vec<&CrateLayout> = layouts.collect();
    let held: Vec<PathBuf> = files
        .iter()
        .filter(|file| layouts.iter().any(|layout| layout.role(file).is_some()))
        .cloned()
        .collect();
    WatchPlan {
        targets: held.iter().cloned().map(WatchTarget::File).collect(),
        files: held,
        unreadable: Vec::new(),
    }
}

/// Plan `directory` and watch it whole when nothing below it is excluded.
fn plan_root(layout: &CrateLayout, directory: &Path, plan: &mut WatchPlan) {
    if plan_directory(layout, directory, plan) {
        plan.targets
            .push(WatchTarget::Tree(directory.to_path_buf()));
    }
}

/// Plan `directory`, and report whether its whole subtree belongs to the crate.
///
/// A subtree that does is left for the caller to watch as one tree. One that
/// does not is watched here: the directory itself, each child subtree that
/// does belong whole, and each indexed file directly inside it. A directory
/// that cannot be read is recorded as unreadable and is never whole. A
/// directory gone before it is read is planned nothing: the report that it
/// went drops what the index held there.
fn plan_directory(layout: &CrateLayout, directory: &Path, plan: &mut WatchPlan) -> bool {
    let (subdirectories, files) = match read_entries(directory) {
        Ok(entries) => entries,
        Err(error) if error.names_a_vanished_path() => return false,
        Err(error) => {
            plan.unreadable.push(Unreadable {
                path: directory.to_path_buf(),
                error,
            });
            return false;
        }
    };
    let subdirectory_count = subdirectories.len();
    let mut whole_subtrees = Vec::with_capacity(subdirectory_count);
    for subdirectory in subdirectories {
        if plan_subdirectory(layout, &subdirectory, plan) {
            whole_subtrees.push(subdirectory);
        }
    }
    let indexed: Vec<PathBuf> = files
        .into_iter()
        .filter(|file| layout.role(file).is_some())
        .collect();
    let whole = whole_subtrees.len() == subdirectory_count;
    if !whole {
        plan.targets
            .push(WatchTarget::Directory(directory.to_path_buf()));
        plan.targets
            .extend(whole_subtrees.into_iter().map(WatchTarget::Tree));
        plan.targets
            .extend(indexed.iter().cloned().map(WatchTarget::File));
    }
    plan.files.extend(indexed);
    whole
}

/// Plan one subdirectory; an excluded one is not watched and is never whole.
fn plan_subdirectory(layout: &CrateLayout, subdirectory: &Path, plan: &mut WatchPlan) -> bool {
    match is_excluded_directory(subdirectory) {
        true => false,
        false => plan_directory(layout, subdirectory, plan),
    }
}
/// Watch a build script the crate's own registrations do not reach, such as
/// one `package.build` names outside the package directory.
fn plan_outlying_build_script(layout: &CrateLayout, targets: &mut Vec<WatchTarget>) {
    let Some(script) = layout.build_script().filter(|script| script.is_file()) else {
        return;
    };
    let reached = targets.iter().any(|target| match target {
        WatchTarget::Tree(tree) => script.starts_with(tree),
        WatchTarget::File(file) => file == script,
        WatchTarget::Directory(_) => false,
    });
    if reached {
        return;
    }
    if let Some(parent) = script.parent() {
        targets.push(WatchTarget::Directory(parent.to_path_buf()));
    }
    targets.push(WatchTarget::File(script.to_path_buf()));
}

/// The subdirectories and the other entries directly inside `directory`.
pub(crate) fn read_entries(directory: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>), IndexError> {
    let io_error = |source| IndexError::Io {
        path: directory.to_string_lossy().into(),
        source,
    };
    let mut subdirectories = Vec::new();
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        match entry.file_type().map_err(io_error)?.is_dir() {
            true => subdirectories.push(entry.path()),
            false => files.push(entry.path()),
        }
    }
    Ok((subdirectories, files))
}
