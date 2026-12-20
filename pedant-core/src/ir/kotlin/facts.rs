//! The facts one Kotlin walk states.

use crate::ir::{ControlFlowFact, IrSpan};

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
    /// Each named class, object, and interface, at any depth, in source order.
    pub types: Box<[KotlinType]>,
    /// The file's top-level types, and how they connect.
    pub type_graph: KotlinTypeGraph,
    /// What the Kotlin checks judge one at a time, in source order.
    pub sites: Box<[KotlinSite]>,
}

/// A function, secondary constructor, or accessor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinCallable {
    /// Its declared name; `constructor`, `get`, or `set` for one that has only
    /// its keyword; `<anonymous>` for an anonymous function.
    pub name: Box<str>,
    /// Where it starts, its modifiers included.
    pub span: IrSpan,
    /// Its value parameters. A receiver and a context parameter are none.
    pub param_count: usize,
    /// Lines from the first line of its body to the last; 0 with no body. An
    /// expression body is its expression.
    pub body_line_count: usize,
}

/// A class, object, or interface and its own methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinType {
    /// Its declared name, or `Companion` for a companion object without one.
    pub name: Box<str>,
    /// Where it starts, its modifiers included.
    pub span: IrSpan,
    /// The functions in its own body that are not `override`.
    pub method_count: usize,
    /// Those of its methods whose body is one call on one of its own
    /// properties: `fun f() = delegate.f()`.
    pub forwarder_count: usize,
}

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KotlinSite {
    /// What stands there.
    pub kind: KotlinSiteKind,
    /// Where it starts.
    pub span: IrSpan,
    /// The spelling it names: an operator, a type, a call, or a declaration.
    pub detail: Box<str>,
}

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
