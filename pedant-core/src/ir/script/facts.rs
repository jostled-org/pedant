//! The facts one script walk states.

use crate::ir::contents::CallableFacts;
use crate::ir::fingerprint::Signature;
use crate::ir::{CallableContents, ControlFlowKind, FnFingerprint, IrSpan};

use super::ScriptDialect;

/// Everything the script checks read about one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptFacts {
    /// The grammar the source was read with.
    pub dialect: ScriptDialect,
    /// Lines in the source, counted the way the Rust pass counts them.
    pub line_count: usize,
    /// Each construct that adds a nesting level, in source order.
    pub control_flow: Box<[ScriptControlFlow]>,
    /// Each function, method, arrow, and signature, in source order.
    pub functions: Box<[ScriptFunction]>,
    /// What each function holds, for its fingerprint.
    pub contents: CallableContents,
    /// Each class, in source order.
    pub classes: Box<[ScriptClass]>,
    /// Each single site a check judges, in source order.
    pub sites: Box<[ScriptSite]>,
}

impl ScriptFacts {
    /// The structural fingerprint of each function.
    pub fn fingerprints(&self) -> Box<[FnFingerprint]> {
        crate::ir::fingerprint::fingerprints(self)
    }
}

impl CallableFacts for ScriptFacts {
    const FAMILY: &'static [u8] = b"script";

    fn signatures(&self) -> Box<[Signature<'_>]> {
        self.functions
            .iter()
            .map(|function| Signature {
                name: &function.name,
                span: function.span,
                param_count: function.param_count,
                returns: function.states_result,
            })
            .collect()
    }

    fn constructs(&self) -> impl Iterator<Item = (Option<usize>, ControlFlowKind)> {
        self.control_flow
            .iter()
            .map(|flow| (flow.containing_fn, flow.kind.shared()))
    }

    fn contents(&self) -> &CallableContents {
        &self.contents
    }
}

/// A construct that adds a nesting level.
///
/// An `else if` link is recorded at the depth and enclosing branch of the
/// `if` that leads its chain, as the Rust pass records one. A function adds
/// no level: a callback is a value, as a Rust closure is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptControlFlow {
    /// What the construct is.
    pub kind: ScriptControlKind,
    /// Where its keyword starts.
    pub span: IrSpan,
    /// Its nesting level; a construct at the top of a body is at depth 1.
    pub depth: usize,
    /// The nearest `if` or `switch` it sits inside, through loops, `try`,
    /// and functions.
    pub parent_branch: Option<ScriptBranch>,
    /// The branches of the chain this `if` leads, its own and each `else if`
    /// and final `else`. Only a chain's leading `if` with an `else` has one.
    pub chain_len: Option<usize>,
    /// Where this `if`'s own `else` starts, if it has one.
    pub else_span: Option<IrSpan>,
    /// The function around it, by its place in
    /// [`functions`](ScriptFacts::functions).
    pub containing_fn: Option<usize>,
}

/// The constructs that add a nesting level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptControlKind {
    /// `if`, and each `else if` link.
    If,
    /// `switch`.
    Switch,
    /// `for (;;)`. Only its body is inside it.
    For,
    /// `for…in` and `for…of`. Only its body is inside it.
    ForIn,
    /// `while`.
    While,
    /// `do…while`.
    DoWhile,
    /// `try`, with its `catch` and `finally`.
    Try,
}

impl ScriptControlKind {
    /// The same construct in the words every language shares.
    fn shared(self) -> ControlFlowKind {
        match self {
            Self::If => ControlFlowKind::If,
            Self::Switch => ControlFlowKind::Match,
            Self::For | Self::ForIn => ControlFlowKind::ForLoop,
            Self::While | Self::DoWhile => ControlFlowKind::WhileLoop,
            Self::Try => ControlFlowKind::Try,
        }
    }
}

/// The branch constructs a nested construct is judged against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptBranch {
    /// Inside an `if` condition or branch.
    If,
    /// Inside a `switch`.
    Switch,
}

/// A function, method, arrow function, or bodiless signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptFunction {
    /// Its declared name, the name it is bound to, or `<anonymous>`.
    pub name: Box<str>,
    /// Where it starts.
    pub span: IrSpan,
    /// Its parameters, without a TypeScript `this` parameter.
    pub param_count: usize,
    /// Whether it states a result type.
    pub states_result: bool,
    /// Lines from the first line of its body to the last; 0 with no body.
    pub body_line_count: usize,
}

/// A class and its own methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptClass {
    /// Its declared name, the name it is bound to, or `<anonymous>`.
    pub name: Box<str>,
    /// Where it starts.
    pub span: IrSpan,
    /// Its methods, accessors, and constructor.
    pub method_count: usize,
    /// Those of its methods whose body is one `this.<field>.<method>(…)` call.
    pub forwarder_count: usize,
}

/// One site of a pattern a script check judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptSite {
    /// What the site is.
    pub kind: ScriptSiteKind,
    /// Where it starts.
    pub span: IrSpan,
    /// What it names, for a kind with more than one spelling.
    pub detail: Option<Box<str>>,
}

/// The single sites the script checks judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptSiteKind {
    /// The TypeScript type `any`.
    AnyType,
    /// A type assertion whose operand is another assertion: `x as unknown as T`.
    AssertionOfAssertion,
    /// A non-null assertion: `x!`.
    NonNullAssertion,
    /// A `@ts-ignore` or `@ts-nocheck` comment. The detail is the directive.
    SuppressionDirective,
    /// A `catch` whose body holds no statement.
    EmptyCatch,
    /// A `throw new …` inside a `catch` that passes neither the caught error
    /// nor a `cause`.
    ThrowWithoutCause,
    /// An async function passed to `forEach`, which does not await it.
    AsyncForEachCallback,
    /// `new Promise(async …)`.
    AsyncPromiseExecutor,
    /// `JSON.parse(JSON.stringify(…))`.
    JsonRoundTrip,
    /// A conditional expression with another as an operand.
    TernaryInTernary,
    /// A `console` call that writes debugging output. The detail is the call.
    ConsoleCall,
    /// An `$effect` whose callback only assigns one name. The detail is the
    /// name.
    EffectAssignsOneName,
    /// A name declared with `$state` of a primitive that nothing writes. The
    /// detail is the name.
    UnwrittenState,
    /// A write to a prop that `$props()` declares without `$bindable()`. The
    /// detail is the prop.
    UnbindablePropWrite,
    /// An import from `svelte/store` in a component's instance script.
    StoreImport,
    /// Svelte 4 syntax in a component's instance script or markup. The detail
    /// is the spelling.
    LegacySyntax,
    /// A `{@html}` tag whose expression is not one string literal, at its
    /// expression.
    RawHtml,
}
