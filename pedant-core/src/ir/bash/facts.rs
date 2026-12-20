//! The facts one Bash walk states.

use crate::ir::contents::CallableFacts;
use crate::ir::extent::signatures;
use crate::ir::fingerprint::Signature;
use crate::ir::{
    Callable, CallableContents, ControlFlowFact, ControlFlowKind, FnFingerprint, LineRange, Site,
};

/// Everything the Bash checks read about one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashFacts {
    /// Lines in the source, counted the way the Rust pass counts them.
    pub line_count: usize,
    /// Each construct that adds a nesting level, in source order. A `case` is
    /// a `Match`, and an `elif` sits at its chain's leading `if`.
    /// `containing_fn` indexes [`callables`](Self::callables).
    pub control_flow: Box<[ControlFlowFact]>,
    /// Each function, at any depth, in source order.
    pub callables: Box<[BashCallable]>,
    /// What each callable holds, for its fingerprint. A command is a call and
    /// an assignment is a binding.
    pub contents: CallableContents,
    /// What the Bash checks judge one at a time, in source order.
    pub sites: Box<[BashSite]>,
    /// Whether the file turns on `errexit`, with `set -e`, `set -o errexit`,
    /// or an `-e` on its `#!` line.
    pub sets_errexit: bool,
    /// The lines of each run of top-level statements the grammar could not
    /// read whole, in source order. None of them gives a fact above.
    pub unread: Box<[LineRange]>,
}

impl BashFacts {
    /// The structural fingerprint of each callable.
    pub fn fingerprints(&self) -> Box<[FnFingerprint]> {
        crate::ir::fingerprint::fingerprints(self)
    }
}

impl CallableFacts for BashFacts {
    const FAMILY: &'static [u8] = b"bash";

    fn signatures(&self) -> Box<[Signature<'_>]> {
        signatures(&self.callables)
    }

    fn constructs(&self) -> impl Iterator<Item = (Option<usize>, ControlFlowKind)> {
        self.control_flow
            .iter()
            .map(|flow| (flow.containing_fn, flow.kind))
    }

    fn contents(&self) -> &CallableContents {
        &self.contents
    }
}

/// A function. Its parameters are the highest numbered parameter its own body
/// names, `$1` to `${N}`; a `shift` is not followed. It states no result.
pub type BashCallable = Callable;

/// One place a Bash check judges.
pub type BashSite = Site<BashSiteKind>;

/// What stands at a [`BashSite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BashSiteKind {
    /// A command list that ends in `|| true` or `|| :`, after a command whose
    /// failure status means a failure. Named by that command.
    HiddenFailure,
    /// A `cd` or `pushd` to a named place whose failure nothing tests: it is
    /// on the left of no `||` or `&&`, and in no condition. Named by the
    /// command.
    UntestedCd,
}
