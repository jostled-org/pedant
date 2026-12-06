//! The files the ignore rules are read from, named by spelling alone.
//!
//! One table for both readers of the rules. The matcher reads these names in
//! every directory it enters, and a live update names a change to one of them
//! as a change to the rules, so a name added to one reader and not the other
//! cannot leave a rule file the walk reads and a live update never reloads.

/// The `.gitignore` file git reads in every directory of a repository.
pub(super) const GITIGNORE_FILE: &str = ".gitignore";

/// The `.ignore` file ripgrep's convention reads in every directory.
pub(super) const IGNORE_FILE: &str = ".ignore";

/// The ignore files the rules read in every directory.
///
/// Only the repository's own two names: no rule file above the root and no
/// global git configuration is read, so two machines index one checkout alike.
const IGNORE_FILES: [&str; 2] = [GITIGNORE_FILE, IGNORE_FILE];

/// The entry whose presence makes a directory a repository of its own.
///
/// A directory or a file: a linked worktree and a submodule carry a `.git`
/// file that points at the repository's real directory.
pub(super) const REPOSITORY_MARKER: &str = ".git";

/// Where a repository keeps its private exclude file, beneath its git
/// directory.
pub(super) const EXCLUDE_FILE: &str = "info/exclude";

/// The exclude file's repository spelling, beneath a `.git` directory.
const EXCLUDE_PATH: &str = ".git/info/exclude";

/// What one rule source is to the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleSource {
    /// A file whose lines are rules: `.gitignore`, `.ignore`, or a
    /// repository's `.git/info/exclude`.
    File,
    /// A `.git` entry, whose presence decides where a repository's rules stop.
    Boundary,
}

/// The rule source one repository path names, and the directory it governs.
///
/// Asked by spelling alone, so a live update names a rule change without a
/// file read. The directory is what a caller tests the hard exclusions
/// against: a `.git` entry is named by a segment those exclusions refuse, and
/// a rule source inside an excluded directory is one the walk never reads.
///
/// An exclude file reached through a `.git` *file* lives outside the
/// repository, so no repository path names it.
pub(crate) fn rule_source(relative: &str) -> Option<(RuleSource, &str)> {
    let (directory, name) = split_name(relative);
    match (IGNORE_FILES.contains(&name), name == REPOSITORY_MARKER) {
        (true, _) => Some((RuleSource::File, directory)),
        (false, true) => Some((RuleSource::Boundary, directory)),
        (false, false) => exclude_directory(relative).map(|owner| (RuleSource::File, owner)),
    }
}

/// One repository path's directory and final name.
fn split_name(relative: &str) -> (&str, &str) {
    match relative.rsplit_once('/') {
        Some(split) => split,
        None => ("", relative),
    }
}

/// The directory whose repository one exclude-file path belongs to.
fn exclude_directory(relative: &str) -> Option<&str> {
    match relative.strip_suffix(EXCLUDE_PATH)? {
        "" => Some(""),
        owner => owner.strip_suffix('/'),
    }
}
