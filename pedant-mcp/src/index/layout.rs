//! Which crate holds a file, and what the file is to that crate.
//!
//! Startup discovery, reindex, and the watcher's registrations all read these
//! rules, so one file has one answer whichever path reached it. The package
//! boundary is Cargo's: a crate's files stop at any directory below its root
//! that holds a `Cargo.toml`, because that directory is a package of its own.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use pedant_lang::FileClassification;
use walkdir::WalkDir;

use super::{IndexError, Unreadable};

/// Directory names a crate's files never come from: build output, version
/// control metadata, and installed npm packages.
const SKIPPED_DIRECTORIES: [&str; 3] = ["target", ".git", "node_modules"];

/// The manifest whose presence makes a directory a package of its own.
const PACKAGE_MANIFEST: &str = "Cargo.toml";

/// Where one crate's files live.
pub(super) struct CrateLayout {
    root: PathBuf,
    build_script: Option<PathBuf>,
}

/// What a file is to the crate that holds it, which decides how it is analyzed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FileRole {
    /// A Rust source under `src/`.
    RustSource,
    /// The script Cargo runs before it compiles the crate.
    BuildScript,
    /// A non-Rust source, or a file that is both source and manifest (`.go`).
    NonRust,
    /// A manifest or hook entry point directly in the crate root.
    Manifest,
}

impl CrateLayout {
    /// A crate rooted at `root` whose build script, if Cargo runs one, is
    /// `build_script`.
    pub(super) fn new(root: PathBuf, build_script: Option<PathBuf>) -> Self {
        Self { root, build_script }
    }

    /// The crate's package directory.
    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// The build script Cargo runs for this crate, if any.
    pub(super) fn build_script(&self) -> Option<&Path> {
        self.build_script.as_deref()
    }

    /// What `path` is to this crate, or `None` when the crate does not hold it.
    ///
    /// The build script is named by the manifest, so it is recognized wherever
    /// it lives. Every other file must sit inside the package boundary, and
    /// its role then follows from its classification and its place: Rust only
    /// under `src/`, manifests only in the root, other sources anywhere.
    pub(super) fn role(&self, path: &Path) -> Option<FileRole> {
        if self.build_script() == Some(path) {
            return Some(FileRole::BuildScript);
        }
        self.relative_inside(path)
            .and_then(|relative| role_by_place(path, relative))
    }

    /// Whether `path` lies inside this crate's package: its build script, or
    /// any path below the root that no excluded directory separates from it.
    pub(super) fn holds(&self, path: &Path) -> bool {
        self.build_script() == Some(path) || self.relative_inside(path).is_some()
    }

    /// Whether a change to `path` can matter to the index: it has a role, or it
    /// has no extension and an edit to its first line can give it one.
    pub(super) fn is_candidate(&self, path: &Path) -> bool {
        self.role(path).is_some() || (path.extension().is_none() && self.holds(path))
    }

    /// Whether `directory` is a directory of this crate's own: inside the
    /// package and not excluded itself.
    pub(super) fn holds_directory(&self, directory: &Path) -> bool {
        directory == self.root
            || (self.relative_inside(directory).is_some() && !is_excluded_directory(directory))
    }

    /// `path` relative to the root, when it lies inside the package boundary.
    fn relative_inside<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        let relative = match path.strip_prefix(&self.root) {
            Ok(relative) => relative,
            Err(_) => return None,
        };
        inside_package(&self.root, relative).then_some(relative)
    }
}

/// The role a classified file takes from where it sits in the package.
///
/// A file with no extension that cannot be read keeps a role, so the read that
/// follows states why.
fn role_by_place(path: &Path, relative: &Path) -> Option<FileRole> {
    let in_root = relative.parent() == Some(Path::new(""));
    match (
        pedant_core::lint::classify_file(path),
        relative.starts_with("src"),
        in_root,
    ) {
        (Ok(FileClassification::Rust), true, _) => Some(FileRole::RustSource),
        (
            Ok(
                FileClassification::Source(_)
                | FileClassification::SourceAndManifest(_)
                | FileClassification::Component,
            )
            | Err(_),
            _,
            _,
        ) => Some(FileRole::NonRust),
        (Ok(FileClassification::Manifest), _, true) => Some(FileRole::Manifest),
        _ => None,
    }
}

/// Whether no directory between the crate root and `relative` is excluded.
fn inside_package(root: &Path, relative: &Path) -> bool {
    relative
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .all(|ancestor| !is_excluded_directory(&root.join(ancestor)))
}

/// Whether a directory below a crate root lies outside the crate: a skipped
/// name, or a package of its own.
pub(super) fn is_excluded_directory(directory: &Path) -> bool {
    let skipped = directory.file_name().is_some_and(|name| {
        SKIPPED_DIRECTORIES
            .iter()
            .any(|skip| name == OsStr::new(skip))
    });
    skipped || directory.join(PACKAGE_MANIFEST).is_file()
}

/// Every file inside the package directory `directory`, without entering an
/// excluded directory, and every entry the walk could not read.
///
/// An unreadable entry does not stop the walk: the files it could reach are
/// still returned, so one locked directory costs its own contents and no more.
/// An entry gone before the walk read it is not unreadable: nothing in it is
/// missing.
pub(super) fn package_files(directory: &Path) -> (Box<[PathBuf]>, Box<[Unreadable]>) {
    let mut files = Vec::new();
    let mut unreadable = Vec::new();
    let walk = WalkDir::new(directory).into_iter().filter_entry(|entry| {
        entry.depth() == 0 || !entry.file_type().is_dir() || !is_excluded_directory(entry.path())
    });
    for entry in walk {
        match entry {
            Ok(entry) if entry.file_type().is_file() => files.push(entry.into_path()),
            Ok(_) => {}
            Err(source) => unreadable.push(walk_failure(directory, source)),
        }
    }
    unreadable.retain(|failure| !failure.error.names_a_vanished_path());
    (files.into_boxed_slice(), unreadable.into_boxed_slice())
}

/// Record one walk failure under the entry it names, or the walk's root.
fn walk_failure(directory: &Path, source: walkdir::Error) -> Unreadable {
    let path = match source.path() {
        Some(path) => path.to_path_buf(),
        None => directory.to_path_buf(),
    };
    Unreadable {
        error: IndexError::Walk {
            path: path.to_string_lossy().into(),
            source,
        },
        path,
    }
}
