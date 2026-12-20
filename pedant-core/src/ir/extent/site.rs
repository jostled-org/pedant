//! A site that one check judges, in any tree-sitter language.

use crate::ir::IrSpan;

/// One place that a check of one language judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site<K> {
    /// What stands there.
    pub kind: K,
    /// Where it starts.
    pub span: IrSpan,
    /// The spelling that the message names: an operator, a type, a call, or a
    /// declaration.
    pub detail: Box<str>,
}
