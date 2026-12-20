//! A callable, as every tree-sitter language states it.

use crate::ir::IrSpan;
use crate::ir::fingerprint::Signature;

/// A function, method, or other callable with a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callable {
    /// Its declared name, or what the language calls one that has none.
    pub name: Box<str>,
    /// Where it starts.
    pub span: IrSpan,
    /// Its parameters, as the checks of its language count them.
    pub param_count: usize,
    /// Whether it states a result type.
    pub states_result: bool,
    /// Lines from the first line of its body to the last; 0 with no body.
    pub body_line_count: usize,
}

/// What a fingerprint reads of each of `callables`.
pub(in crate::ir) fn signatures(callables: &[Callable]) -> Box<[Signature<'_>]> {
    callables
        .iter()
        .map(|callable| Signature {
            name: &callable.name,
            span: callable.span,
            param_count: callable.param_count,
            returns: callable.states_result,
        })
        .collect()
}
