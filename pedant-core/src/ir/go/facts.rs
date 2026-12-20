//! The facts one Go source states.

use crate::ir::contents::CallableFacts;
use crate::ir::extent::signatures;
use crate::ir::fingerprint::Signature;
use crate::ir::{
    Callable, CallableContents, ControlFlowFact, ControlFlowKind, FnFingerprint, MethodOwner, Site,
};

/// Everything the Go checks read about one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoFacts {
    /// Lines in the source, counted the way the Rust pass counts them.
    pub line_count: usize,
    /// Each construct that adds a nesting level, in source order. A `switch`
    /// and a `select` are each a `Match`, and every `for` is a `ForLoop`. An
    /// error guard, an `if` that leaves when a name is not `nil`, states no
    /// branch around it. `containing_fn` indexes [`callables`](Self::callables).
    pub control_flow: Box<[ControlFlowFact]>,
    /// Each declared function and method, in source order.
    pub callables: Box<[GoCallable]>,
    /// What each callable holds, for its fingerprint.
    pub contents: CallableContents,
    /// Each type that this file declares a method on, by name.
    pub types: Box<[GoType]>,
    /// What the Go checks judge one at a time, in source order.
    pub sites: Box<[GoSite]>,
}

impl GoFacts {
    /// The structural fingerprint of each callable.
    pub fn fingerprints(&self) -> Box<[FnFingerprint]> {
        crate::ir::fingerprint::fingerprints(self)
    }
}

impl CallableFacts for GoFacts {
    const FAMILY: &'static [u8] = b"go";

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

/// A declared function or method. Its parameters are each name, and each type
/// with no name. A receiver and a leading `context.Context` are none.
pub type GoCallable = Callable;

/// The methods this file declares on one type. It starts at the type's
/// declaration, or at its first method when another file declares the type. A
/// forwarder is a method whose body is one call on one of the receiver's
/// fields: `return s.x.F(…)`.
pub type GoType = MethodOwner;

/// One place a Go check judges.
pub type GoSite = Site<GoSiteKind>;

/// What stands at a [`GoSite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoSiteKind {
    /// A call whose error goes to a blank or to nothing. Named by what it
    /// calls.
    DiscardedError,
    /// A `go` statement that runs a loop nothing leaves.
    EndlessGoroutine,
    /// A call of the builtin `panic`, outside `package main`, a `Must`
    /// function, and `init`, with a value that is not a recovered one.
    LibraryPanic,
    /// A struct field that holds a `context.Context`. Named by the field.
    StoredContext,
}
