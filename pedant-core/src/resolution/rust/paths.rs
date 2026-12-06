//! Canonical-root authority and repository-relative path normalization.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::error::RustProjectError;
use crate::resolution::confinement::absent_or_dangling;
use crate::resolution::path_normalization::{RelativePathError, lexically_inside};
use crate::resolution::paths::RootError;

pub(super) use crate::resolution::paths::path_text;

/// Resolve the supplied root to its canonical directory form.
pub(super) fn canonical_root(root: &Path) -> Result<PathBuf, RustProjectError> {
    crate::resolution::paths::canonical_root(root).map_err(|error| RustProjectError::InvalidRoot {
        path: path_text(root),
        reason: RootError::reason(error),
    })
}

/// Normalize a path inside the root to repository-relative `/`-separated text.
///
/// Owned rather than shared, for the seams that render one path, read it once,
/// and drop it: a failure payload naming the source that escaped. A caller that
/// hands the same path to several holders asks [`relative_shared`] instead,
/// rather than copying the text again on the way into an `Arc`.
pub(super) fn relative_text(root: &Path, path: &Path) -> Result<Box<str>, RustProjectError> {
    crate::resolution::path_normalization::relative_text(root, path)
        .map_err(|error| unrelative(error, root, path))
}

/// The same normalized text, shared rather than copied, for the canonical
/// path a manifest identity is named by. A target entry, which a manifest may
/// spell with `..`, asks [`declared_relative`].
pub(super) fn relative_shared(root: &Path, path: &Path) -> Result<Arc<str>, RustProjectError> {
    crate::resolution::path_normalization::relative_shared(root, path)
        .map_err(|error| unrelative(error, root, path))
}

/// The shared spelling of a path a manifest declares, refused when it climbs
/// out of the root.
///
/// The rendering keeps `..` segments, so `repo/../outside.rs` would render as
/// `../outside.rs`, a spelling no repository-relative reader can resolve
/// inside the root. A declared path that leaves the root is refused as out of
/// root instead.
pub(super) fn declared_relative(root: &Path, path: &Path) -> Result<Arc<str>, RustProjectError> {
    match lexically_inside(root, path) {
        true => relative_shared(root, path),
        false => Err(RustProjectError::OutOfRoot {
            path: path_text(path),
            root: path_text(root),
        }),
    }
}

/// Why one path has no repository-relative spelling, in this loader's words.
///
/// Published beside the two renderings above, because the shared snapshot store
/// renders its own keys into a buffer it owns and needs only this loader's name
/// for a render that refused.
pub(super) fn unrelative(error: RelativePathError, root: &Path, path: &Path) -> RustProjectError {
    match error {
        RelativePathError::OutsideRoot => RustProjectError::OutOfRoot {
            path: path_text(path),
            root: path_text(root),
        },
        RelativePathError::NonUtf8 => RustProjectError::NonUtf8Path {
            path: path_text(path),
        },
    }
}

/// Whether `path` is the root itself or lies beneath it.
pub(super) fn contains(root: &Path, path: &Path) -> bool {
    path.starts_with(root)
}

/// Read one directory's entries, reporting the path that could not be listed.
pub(super) fn read_directory(path: &Path) -> Result<Box<[std::fs::DirEntry]>, RustProjectError> {
    let entries = std::fs::read_dir(path).map_err(|source| RustProjectError::ManifestRead {
        path: path_text(path),
        source,
    })?;
    entries
        .collect::<Result<Box<[_]>, _>>()
        .map_err(|source| RustProjectError::ManifestRead {
            path: path_text(path),
            source,
        })
}

/// Canonical form of a directory's manifest, or `None` when it has none.
///
/// A directory that holds no `Cargo.toml` is absence. Every other read failure —
/// a denied permission, a symlink loop, a dangling link — is reported, so a
/// declared member cannot drop out of a load unseen. What counts as a dangling
/// link is [`absent_or_dangling`]'s answer, the one every confined read takes.
pub(super) fn canonical_manifest(directory: &Path) -> Result<Option<PathBuf>, RustProjectError> {
    let manifest = directory.join("Cargo.toml");
    let unreadable = |source| RustProjectError::ManifestRead {
        path: path_text(&manifest),
        source,
    };
    match std::fs::canonicalize(&manifest) {
        Ok(canonical) => Ok(canonical.is_file().then_some(canonical)),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            absent_or_dangling(&manifest)
                .map(|()| None)
                .map_err(unreadable)
        }
        Err(source) => Err(unreadable(source)),
    }
}
