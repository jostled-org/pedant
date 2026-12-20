//! One normalized batch: everything a live update treats as a single change.
//!
//! Normalization answers three questions before a rebuild is worth starting.
//! Which reported paths are this repository's at all — that question belongs to
//! [`keyed`](super::key::keyed). What each of them is to the corpus. And what
//! one path's several reports add up to, because a single editor save arrives
//! as a create and two modifies on some hosts and as one modify on others, and
//! a repository does not change three times because of it.
//!
//! A name the index cannot key at all is neither admitted nor discarded. It is
//! counted, and the count alone is enough to make the batch select something:
//! there is no row to carry a name with no repository spelling, and the rebuild
//! the count forces is what records the refusal, under the classification the
//! corpus walk already owns.
//!
//! A directory that arrived or left is counted for the same reason: no row can
//! name the files it took along, and the rebuild reads what is there now.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::index::{CanonicalRoot, CodeIntelligenceState, IgnoreRules};

use super::change::{ChangeKind, ChangeRole, ObservedChange, SourceChange};
use super::directory::Directories;
use super::fold::Folded;
use super::key::{Keyed, keyed};

/// Everything one live update treats as a single change.
///
/// The rows are shared rather than owned outright, because a batch is read by
/// copying it. The ledger keeps the last transaction and hands back a clone of
/// the whole ledger on every read, and the published `apply` clones the
/// transaction it records — so an owned slice copied every row of a
/// checkout-sized batch on each of those, for rows nothing writes to once
/// normalization has returned them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventBatch {
    changes: Arc<[SourceChange]>,
    unkeyable: u32,
    directories: u32,
}

impl EventBatch {
    /// The batch one sequence of reported changes normalizes to.
    ///
    /// The ignore rules are borrowed mutably because they cache the rules of
    /// every directory they reach. The first batch naming a
    /// directory reads the rule files above it; every later batch naming the
    /// same directory reads nothing. The published state says what a directory
    /// that left took with it.
    pub(super) fn normalized(
        root: &CanonicalRoot,
        rules: &mut IgnoreRules,
        published: &CodeIntelligenceState,
        observed: &[ObservedChange],
    ) -> Self {
        let mut folded: BTreeMap<Arc<str>, Folded> = BTreeMap::new();
        let mut unkeyable = 0_u32;
        let mut directories = Directories::over(published);
        for change in observed {
            match keyed(root, rules, change.path()) {
                Keyed::Discarded => (),
                Keyed::Unkeyable => unkeyable = unkeyable.saturating_add(1),
                Keyed::Unrecognized { relative } => directories.read(rules, change, relative),
                Keyed::Admitted { relative, role } => {
                    admit(&mut folded, &relative, role, change.settled());
                }
                Keyed::Boundary { relative } => bounded(&mut folded, &relative, change),
            }
        }
        let mut changes: Vec<SourceChange> = folded
            .into_iter()
            .map(|(path, folded)| folded.stated(path))
            .collect();
        changes.sort();
        Self {
            changes: Arc::from(changes),
            unkeyable,
            directories: directories.count(),
        }
    }

    /// The batch a transaction nothing reported applies.
    ///
    /// For the rebuild that follows registering an observation. It names
    /// nothing because nothing reported it, and the rebuild it carries is what
    /// reaches the changes no report ever will.
    pub(super) fn unreported() -> Self {
        Self {
            changes: Arc::default(),
            unkeyable: 0,
            directories: 0,
        }
    }

    /// Every normalized row, in role then path then kind order.
    pub fn changes(&self) -> &[SourceChange] {
        &self.changes
    }

    /// How many reported names beneath the root this index cannot key.
    ///
    /// A count rather than rows, because a row is keyed by the repository path
    /// these names do not have. What states them is the rebuild the count
    /// forces: the corpus walk reaches the same names and records each one as
    /// an issue, under the classification that walk already owns.
    pub fn unkeyable(&self) -> u32 {
        self.unkeyable
    }

    /// How many directories arrived with something to read, or left with
    /// something the published index names. Each is counted once.
    ///
    /// A count rather than rows, because a directory is no corpus member. What
    /// it holds may never be reported, so the count forces the rebuild that
    /// reads the tree as it is now.
    pub fn directories(&self) -> u32 {
        self.directories
    }

    /// Whether this batch selects nothing this index answers for.
    ///
    /// A batch holding only unkeyable names, or only directories that arrived or
    /// left, selects something. The names have no repository spelling, so no row can carry them, and calling the batch
    /// empty would discard the one refusal a live update has no other way to
    /// state.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.unkeyable == 0 && self.directories == 0
    }

    /// Whether this batch changes what the corpus walk reads its rules from.
    ///
    /// The rules answer from the rule files as they were when they first
    /// reached each directory, so the one change that can make their answers
    /// wrong is a change to those files, or to a `.git` entry that decides
    /// where a repository's rules stop. A directory that arrives can bring such
    /// a file to a place whose rules were already read, and no report names it.
    /// Reported here rather than inspected by the caller, because the caller
    /// would be reading the role vocabulary this module owns to ask a question
    /// this module can answer.
    pub(super) fn restates_rules(&self) -> bool {
        self.directories > 0
            || self
                .changes
                .iter()
                .any(|change| change.role() == ChangeRole::Ignore)
    }
}

/// Fold one report about a `.git` entry, where it states a rule change.
///
/// The entry's presence is the rule: a repository's git rules stop where one
/// appears and reach on where one goes. A `.git` directory's own modification
/// is every git command's write inside it — a kqueue host reports exactly that
/// — and it changes no rule, so it is dropped. A `.git` *file* names the
/// repository's real directory, so a rewrite of one is a rule change.
fn bounded(folded: &mut BTreeMap<Arc<str>, Folded>, relative: &str, change: &ObservedChange) {
    match change.settled() {
        ChangeKind::Modified if !change.path().is_file() => (),
        kind => admit(folded, relative, ChangeRole::Ignore, kind),
    }
}

/// Fold one admitted report into the row its path already holds, or open one.
///
/// The key is probed borrowed and copied only where the map does not hold it. A
/// `cargo build` or a checkout puts thousands of reports through here per batch
/// and most of them name a path the batch already holds, so an entry keyed by
/// an owned share copied every one of those names to reach a row already there.
fn admit(
    folded: &mut BTreeMap<Arc<str>, Folded>,
    relative: &str,
    role: ChangeRole,
    kind: ChangeKind,
) {
    match folded.get_mut(relative) {
        Some(held) => held.observe(kind),
        None => {
            folded.insert(Arc::from(relative), Folded::opened(role, kind));
        }
    }
}
