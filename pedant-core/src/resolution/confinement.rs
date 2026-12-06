//! Whether one path is a confined location beneath a repository root.
//!
//! One owner, because a confinement rule that existed twice could hold for the
//! seam that asked and not for the seam that read. Every seam in either language
//! takes its answer from here and maps it into the typed error its own boundary
//! publishes: the Rust store that resolves a module candidate, the Rust provider
//! that opens a source, and the Go loader, discovery walk, and provider through
//! their own `PathFault`.
//!
//! Three answers, not two. A path the root does not hold is absence, which the
//! Go tree reports as absence and the Rust tree folds back into the not-found
//! read it is. That fold lives here as [`canonical_present`], so the two Rust
//! seams cannot disagree about what a missing candidate is called.
//!
//! Absence means no entry at all. A link that resolves to nothing is an entry
//! the tree holds, so [`absent_or_dangling`] reports it, and so does every seam
//! that asks either question here.

use std::path::{Path, PathBuf};

/// Why one path is not a confined location beneath a repository root.
///
/// Two answers, because a caller has to tell them apart: a path the filesystem
/// refused to resolve says nothing about where it is, while a path that
/// resolved and landed outside says exactly where it is and that the root does
/// not hold it.
pub(crate) enum ConfinementFault {
    /// The path could not be resolved at all.
    Unreadable(std::io::Error),
    /// The path resolves outside the root, in the canonical form it resolved to.
    OutOfRoot {
        /// Where the path actually landed, after every link was followed.
        canonical: PathBuf,
    },
}

/// The canonical form of `path`, absent when the root holds nothing there, and
/// refused when it resolves outside `root`.
///
/// Symlinks are followed before the decision, so a link inside the root that
/// points outside it is refused rather than read. One owner, because a
/// confinement rule that existed twice could hold for the seam that asked and
/// not for the seam that read.
///
/// Only "no such file" with no entry there is absence. Every other read
/// failure — a denied permission, a symlink loop, a dangling link, an
/// over-long name — is reported, so a source nobody may read cannot be
/// reported as one the repository never held. A path that resolves outside the
/// root is refused here rather than reported as absent, so a symlink cannot
/// widen what a caller goes on to read.
pub(crate) fn canonical_inside(
    root: &Path,
    path: &Path,
) -> Result<Option<PathBuf>, ConfinementFault> {
    let canonical = match std::fs::canonicalize(path) {
        Ok(canonical) => canonical,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return absent_or_dangling(path)
                .map(|()| None)
                .map_err(ConfinementFault::Unreadable);
        }
        Err(source) => return Err(ConfinementFault::Unreadable(source)),
    };
    match canonical.starts_with(root) {
        true => Ok(Some(canonical)),
        false => Err(ConfinementFault::OutOfRoot { canonical }),
    }
}

/// The same answer for a seam that states no absence.
///
/// Both Rust seams name a path they expect the root to hold, so nothing there is
/// the not-found read it is rather than a third outcome they would each have to
/// invent a spelling for.
pub(crate) fn canonical_present(root: &Path, path: &Path) -> Result<PathBuf, ConfinementFault> {
    canonical_inside(root, path)?.ok_or_else(|| {
        ConfinementFault::Unreadable(std::io::Error::from(std::io::ErrorKind::NotFound))
    })
}

/// Whether a "no such file" answer for `path` is absence or a dangling link.
///
/// Resolving a path says "no such file" both when nothing is there and when a
/// link on the way points at nothing. Only the first is absence. The nearest
/// entry that does exist, walking up from `path`, tells them apart: when it is a
/// link that resolves nowhere, the tree holds a broken entry, and that is
/// reported rather than read as a path the repository never held. A link to a
/// directory that exists but lacks the rest of `path` is absence.
pub(crate) fn absent_or_dangling(path: &Path) -> Result<(), std::io::Error> {
    let nearest = path
        .ancestors()
        .map(|entry| (entry, std::fs::symlink_metadata(entry)))
        .find(|(_, found)| !matches!(found, Err(error) if error.kind() == std::io::ErrorKind::NotFound));
    match nearest {
        Some((entry, Ok(metadata))) if metadata.file_type().is_symlink() => resolves(entry),
        Some((_, Err(error))) => Err(error),
        Some((_, Ok(_))) | None => Ok(()),
    }
}

/// Whether one existing link resolves; a link to nothing is a reported fault.
fn resolves(link: &Path) -> Result<(), std::io::Error> {
    match std::fs::metadata(link) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{} is a symbolic link to nothing", link.display()),
        )),
        Err(error) => Err(error),
    }
}
