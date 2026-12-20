//! Which directories one batch saw arrive or leave.
//!
//! A host reports a directory that moves as one name. No report has to name the
//! files it took along, and a file written into a new directory at once can be
//! written before the host watches it. So the batch counts the directory, and
//! the rebuild that the count forces reads what it holds.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::Path;

use crate::index::{CodeIntelligenceState, IgnoreRules, holds_project_file};

use super::change::ObservedChange;

/// The directories met so far in one batch.
pub(super) struct Directories<'state> {
    /// The state whose files a directory can take along.
    published: &'state CodeIntelligenceState,
    /// Each project authority, and each path an issue names, read on first use.
    qualifiers: OnceCell<BTreeSet<&'state str>>,
    /// Each directory that arrived or left.
    moved: BTreeSet<Box<str>>,
}

impl<'state> Directories<'state> {
    /// No directory met yet, over the state the batch is keyed for.
    pub(super) fn over(published: &'state CodeIntelligenceState) -> Self {
        Self {
            published,
            qualifiers: OnceCell::new(),
            moved: BTreeSet::new(),
        }
    }

    /// Read one report about a name that no corpus member has.
    pub(super) fn read(
        &mut self,
        rules: &mut IgnoreRules,
        change: &ObservedChange,
        relative: Box<str>,
    ) {
        if !self.moved.contains(&relative)
            && (self.left(change, &relative) || arrived(rules, change, &relative))
        {
            self.moved.insert(relative);
        }
    }

    /// How many directories arrived or left, each counted once.
    pub(super) fn count(&self) -> u32 {
        u32::try_from(self.moved.len()).unwrap_or(u32::MAX)
    }

    /// Whether a directory left with something the published state names.
    ///
    /// The state is asked first, because it answers without a `stat`, and an
    /// editor removes a temporary file on every save.
    fn left(&self, change: &ObservedChange, relative: &str) -> bool {
        self.is_named(relative) && change.takes_away()
    }

    /// Whether the published state names a source, a project, or a refusal
    /// beneath `directory`, or a refusal of the directory itself.
    fn is_named(&self, directory: &str) -> bool {
        let beneath = format!("{directory}/");
        let files = self.published.index().files();
        let first = files.partition_point(|file| file.path() < beneath.as_str());
        let qualifiers = self.qualifiers.get_or_init(|| qualifiers(self.published));
        files
            .get(first)
            .is_some_and(|file| file.path().starts_with(&beneath))
            || qualifiers.contains(directory)
            || qualifiers
                .range(beneath.as_str()..)
                .next()
                .is_some_and(|named| named.starts_with(&beneath))
    }
}

/// Whether a directory arrived with something a rebuild can read.
///
/// The walk enters every directory the rules leave in. One they leave out can
/// still hold a source that a project loader reads.
fn arrived(rules: &mut IgnoreRules, change: &ObservedChange, relative: &str) -> bool {
    change.brings_a_directory()
        && (!rules.ignores(Path::new(relative), true) || holds_project_file(change.path()))
}

/// Every project authority of `published`, and every path an issue names.
fn qualifiers(published: &CodeIntelligenceState) -> BTreeSet<&str> {
    let authorities = published.index().projects().iter();
    let issues = published.issues().iter();
    authorities
        .map(|project| project.key().authority())
        .chain(issues.map(|issue| issue.scope().name()))
        .collect()
}
