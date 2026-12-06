//! The two public entry points, and the request rule every platform shares.

use std::fs::File;
use std::io;
use std::path::{Component, Path};

use super::error::ConfinedOpenError;
#[cfg(not(unix))]
use super::identity as platform;
#[cfg(unix)]
use super::walk as platform;

/// Open `path`, a location inside `root`, as the file the root holds there.
///
/// `root` is the canonical repository root. `path` is absolute; it is usually
/// the canonical spelling a confinement check returned, and it may also pass
/// through links inside the root, which are followed while they land inside.
///
/// # Errors
///
/// [`ConfinedOpenError::Escaped`] when the path, or a link on it, leads
/// outside `root`. [`ConfinedOpenError::Unreadable`] when either path is not
/// absolute or climbs by name with `..`, when a link loops, and when an entry
/// cannot be opened. [`ConfinedOpenError::Replaced`] only where the platform
/// checks identity after the open (see the module documentation).
pub fn open_confined(root: &Path, path: &Path) -> Result<File, ConfinedOpenError> {
    open_confined_stepwise(root, path, |_| ())
}

/// [`open_confined`], telling `before_step` each entry just before the open
/// steps through it.
///
/// Published so the race the open answers can be driven: a caller can change
/// the tree at exactly one step and read what the open did about it. On Unix
/// each entry is the absolute path of one directory or link the walk is about
/// to open, a link's target walked as entries of its own; the root and its
/// ancestors are not entries, because the walk never steps through them. On
/// every other platform the one entry is `path` itself.
///
/// # Errors
///
/// Every failure of [`open_confined`].
pub fn open_confined_stepwise<Before: FnMut(&Path)>(
    root: &Path,
    path: &Path,
    before_step: Before,
) -> Result<File, ConfinedOpenError> {
    requested(root)?;
    requested(path)?;
    platform::open(root, path, before_step)
}

/// Refuse a path whose meaning would depend on links not yet read.
///
/// A relative path depends on the working directory, and `..` after a link
/// names the link target's parent rather than the parent written before it,
/// so neither says which entry the caller means.
fn requested(path: &Path) -> Result<(), ConfinedOpenError> {
    let climbs = path
        .components()
        .any(|component| matches!(component, Component::ParentDir));
    match (path.is_absolute(), climbs) {
        (true, false) => Ok(()),
        (false, _) => Err(invalid(path, "is not absolute")),
        (true, true) => Err(invalid(path, "climbs by name with `..`")),
    }
}

/// One refused request, as the unreadable path it is.
fn invalid(path: &Path, reason: &str) -> ConfinedOpenError {
    ConfinedOpenError::Unreadable(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the confined path {} {reason}", path.display()),
    ))
}
