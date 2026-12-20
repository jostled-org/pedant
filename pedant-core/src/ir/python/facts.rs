//! The facts one Python walk states.

use crate::ir::contents::CallableFacts;
use crate::ir::extent::signatures;
use crate::ir::fingerprint::Signature;
use crate::ir::{
    Callable, CallableContents, ControlFlowFact, ControlFlowKind, FnFingerprint, MethodOwner, Site,
};

/// Everything the Python checks read about one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonFacts {
    /// Lines in the source, counted the way the Rust pass counts them.
    pub line_count: usize,
    /// Each construct that adds a nesting level, in source order. A `match` is
    /// a `Match`, and an `elif` sits at its chain's leading `if`.
    /// `containing_fn` indexes [`callables`](Self::callables).
    pub control_flow: Box<[ControlFlowFact]>,
    /// Each function and method, at any depth, in source order. An
    /// `@overload` signature is none.
    pub callables: Box<[PythonCallable]>,
    /// What each callable holds, for its fingerprint.
    pub contents: CallableContents,
    /// Each class, at any depth, in source order.
    pub classes: Box<[PythonClass]>,
    /// What the Python checks judge one at a time, in source order.
    pub sites: Box<[PythonSite]>,
}

impl PythonFacts {
    /// The structural fingerprint of each callable.
    pub fn fingerprints(&self) -> Box<[FnFingerprint]> {
        crate::ir::fingerprint::fingerprints(self)
    }
}

impl CallableFacts for PythonFacts {
    const FAMILY: &'static [u8] = b"python";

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

/// A function or method. Each parameter counts, with `*args` and `**kwargs` as
/// one each. The first parameter of a method is none, unless the method is a
/// `@staticmethod`. Its body starts after its docstring.
pub type PythonCallable = Callable;

/// A class, and the distinct names its own body defines with `def`. A name
/// with two leading and two trailing underscores, an `@override`, and an
/// `@overload` are none. A forwarder is a method whose body is one call on one
/// of its own fields: `return self.x.f(…)`.
pub type PythonClass = MethodOwner;

/// One place a Python check judges.
pub type PythonSite = Site<PythonSiteKind>;

/// What stands at a [`PythonSite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonSiteKind {
    /// One `except` clause, named by what it catches, or `except` when it
    /// names nothing.
    Except(ExceptClause),
    /// A `contextlib.suppress` of `Exception` or `BaseException`. Named by what
    /// it calls.
    SuppressEverything,
    /// A `raise` of a call, inside an `except`, with no `from`. Named by what
    /// it raises.
    RaiseWithoutCause,
    /// A call that blocks, in a coroutine. Named by what it calls.
    BlockingCall,
    /// A module-level container that a function changes, or a name that a
    /// function rebinds with `global`. Named by the name.
    SharedMutableState,
}

/// What one `except` clause catches, and what it does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptClause {
    /// Whether it names nothing, `Exception`, or `BaseException`.
    pub catches_everything: bool,
    /// Whether its body holds only `pass`, `...`, or a string.
    pub is_empty: bool,
    /// Whether its body holds a `raise`, with no function between.
    pub raises: bool,
}
