//! The corpus walk's ignore rules, held open across batches and reopened when a
//! batch changes them.
//!
//! The rules compile one directory's rule files the first time a path beneath
//! it is asked about, so held across batches they read each `.gitignore` once
//! for the life of the index instead of once per report — and normalization
//! asks them about every source a host writes.
//!
//! Held open is what makes reopening necessary. The rules answer from the rule
//! files as they stood when they first reached each directory, so a rule that
//! stopped ignoring a tree would otherwise keep that tree out of every later
//! batch — a live index quietly no longer following its repository, which is
//! worse than the rebuild the rules exist to save.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::index::{CanonicalRoot, CodeIntelligenceState, IgnoreRules};

use super::batch::EventBatch;
use super::change::ObservedChange;

/// The rules a live index keys its batches against.
pub(super) struct LiveRules {
    opened: Mutex<IgnoreRules>,
}

impl LiveRules {
    /// Open the rules for one repository root.
    pub(super) fn opened(root: &Path) -> Self {
        Self {
            opened: Mutex::new(IgnoreRules::opened(root)),
        }
    }

    /// The batch one sequence of reported changes normalizes to.
    ///
    /// A refused lock is not a refusal a caller could act on: a live index
    /// whose rules were poisoned still keys every path the same way, and the
    /// only cost of normalizing with them is a rebuild that publishes what it
    /// already had. So the lock's own state is what is passed.
    pub(super) fn normalized(
        &self,
        root: &CanonicalRoot,
        published: &CodeIntelligenceState,
        observed: &[ObservedChange],
    ) -> EventBatch {
        EventBatch::normalized(root, &mut self.held(), published, observed)
    }

    /// Open the rules again where the transaction that just ran changed them.
    ///
    /// Called under the indexer's lock, so the rules a batch keyed on the
    /// applying thread's own path are never older than the index it is keyed
    /// for.
    pub(super) fn reloaded(&self, root: &Path, reload: bool) {
        match reload {
            false => (),
            true => *self.held() = IgnoreRules::opened(root),
        }
    }

    /// The rules, whatever a panic elsewhere left the lock saying.
    fn held(&self) -> MutexGuard<'_, IgnoreRules> {
        match self.opened.lock() {
            Ok(guard) => guard,
            Err(poisoned) => PoisonError::into_inner(poisoned),
        }
    }
}
