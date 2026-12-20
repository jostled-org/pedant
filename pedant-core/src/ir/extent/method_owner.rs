//! A type and its methods, as every tree-sitter language states them.

use crate::ir::IrSpan;

/// A type, and the methods that a file gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodOwner {
    /// Its name.
    pub name: Box<str>,
    /// Where it starts.
    pub span: IrSpan,
    /// Its methods, as the checks of its language count them.
    pub method_count: usize,
    /// Those of its methods whose body is one call on one of its own fields or
    /// properties.
    pub forwarder_count: usize,
}
