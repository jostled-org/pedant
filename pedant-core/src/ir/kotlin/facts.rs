//! The facts one Kotlin walk states.

use crate::ir::contents::CallableFacts;
use crate::ir::extent::signatures;
use crate::ir::fingerprint::Signature;
use crate::ir::{
    Callable, CallableContents, ControlFlowFact, ControlFlowKind, FnFingerprint, MethodOwner, Site,
};

/// Everything the Kotlin checks read about one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinFacts {
    /// Lines in the source, counted the way the Rust pass counts them.
    pub line_count: usize,
    /// Each construct that adds a nesting level, in source order. A `when` is
    /// a `Match`, and a `do…while` is a `WhileLoop`. `containing_fn` indexes
    /// [`callables`](Self::callables).
    pub control_flow: Box<[ControlFlowFact]>,
    /// Each function, secondary constructor, and accessor with a body, in
    /// source order.
    pub callables: Box<[KotlinCallable]>,
    /// What each callable holds, for its fingerprint.
    pub contents: CallableContents,
    /// Each named class, object, and interface, at any depth, in source order.
    pub types: Box<[KotlinType]>,
    /// The file's top-level types, and how they connect.
    pub type_graph: KotlinTypeGraph,
    /// What the Kotlin checks judge one at a time, in source order.
    pub sites: Box<[KotlinSite]>,
}

impl KotlinFacts {
    /// The structural fingerprint of each callable.
    pub fn fingerprints(&self) -> Box<[FnFingerprint]> {
        crate::ir::fingerprint::fingerprints(self)
    }
}

impl CallableFacts for KotlinFacts {
    const FAMILY: &'static [u8] = b"kotlin";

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

/// A function, secondary constructor, or accessor. Its name is `constructor`,
/// `get`, or `set` for one that has only its keyword, and `<anonymous>` for an
/// anonymous function. Its span starts at its modifiers. A receiver and a
/// context parameter are no parameters, and an expression body is its
/// expression.
pub type KotlinCallable = Callable;

/// A class, object, or interface, and the functions in its own body that are
/// not `override`. Its name is `Companion` for a companion object without one,
/// and a forwarder is one whose body is one call on one of its own properties:
/// `fun f() = delegate.f()`.
pub type KotlinType = MethodOwner;

/// A file's own top-level types and type aliases, and the pairs of them that
/// one declaration names together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinTypeGraph {
    /// Their names, sorted.
    pub names: Box<[Box<str>]>,
    /// The connected pairs, each as two indexes into [`names`](Self::names),
    /// the lower first.
    pub edges: Box<[(usize, usize)]>,
}

/// One place a Kotlin check judges.
pub type KotlinSite = Site<KotlinSiteKind>;

/// What stands at a [`KotlinSite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KotlinSiteKind {
    /// `x!!`.
    NotNullAssertion,
    /// One `catch` clause, named by its type.
    CatchClause(CatchClause),
    /// A `throw` of a call, inside a `catch`, that does not pass on the caught
    /// exception. Named by what it throws.
    ThrowWithoutCause,
    /// A `runCatching` call in suspend context.
    SuspendedRunCatching,
    /// A coroutine scope nothing can cancel, used where it stands.
    UnownedScope,
    /// A `runBlocking` call outside a top-level `main`.
    RunBlockingCall {
        /// Whether it runs with the file, in no function and no type. In a
        /// script, that is the main program.
        outside_functions: bool,
    },
    /// `Dispatchers.IO` and its siblings, outside a default value and a
    /// declaration annotated `@Provides`.
    DispatcherReference,
    /// A property visible outside its file that holds a mutable collection or
    /// state holder. Named by the property.
    ExposedMutableProperty,
    /// A `var` in a data class's primary constructor. Named by the property.
    MutableDataClassProperty,
    /// A `lateinit` property with no annotation. Named by the property.
    UnannotatedLateinit,
    /// A scope function whose lambda calls another, stated once, at the
    /// outermost.
    NestedScopeFunctions,
    /// A function or property visible outside its file that is declared as a
    /// `Pair` or a `Triple`. Named by the declaration.
    TupleDeclaration,
    /// The file, when two or more extensions of one type are all it declares.
    /// Named by the type.
    OnlyExtensions,
}

/// What one `catch` clause catches, and what it does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchClause {
    /// How much its type covers.
    pub caught: CaughtType,
    /// Whether it runs in suspend context, where cancellation arrives as an
    /// exception.
    pub in_suspend: bool,
    /// Whether an earlier clause of the same `try` catches cancellation.
    pub after_cancellation: bool,
    /// Whether its body holds no statement.
    pub is_empty: bool,
    /// Whether its body holds a `throw`, with no function between.
    pub throws: bool,
    /// Whether its body calls `ensureActive`, with no function between.
    pub ensures_active: bool,
}

/// How much the type of a `catch` clause covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaughtType {
    /// `CancellationException` itself.
    Cancellation,
    /// `Exception`, `Throwable`, or `RuntimeException`.
    Everything,
    /// `IllegalStateException`, which `CancellationException` extends.
    IllegalState,
    /// Any other type.
    Other,
}
