//! Physical sites retain zero-based byte coordinates for the graph and outline.
use pedant_types::{ResolutionGap, SourcePosition, StructureSpan};
use std::ops::Range;

#[derive(Debug, Clone)]
/// The same physical token in outline and graph coordinates.
pub struct Site {
    /// Byte range and one-based lines.
    pub span: StructureSpan,
    /// Zero-based start position.
    pub start: SourcePosition,
    /// Exclusive end position.
    pub end: SourcePosition,
    /// Nearest enclosing declaration ordinal.
    pub owner: Option<u32>,
}
#[derive(Debug)]
/// Binding metadata for one named declaration.
pub struct Declaration {
    /// Position in the source inventory.
    pub ordinal: u32,
    /// Token extent and lexical owner.
    pub site: Site,
    /// Explicit qualifier of an out-of-line definition.
    pub qualifier: Box<str>,
    /// Number of C# generic parameters that distinguish a type from its namesakes.
    pub arity: usize,
    /// Whether an export statement exposes this declaration.
    pub exported: bool,
    /// Whether this declaration supplies the default export.
    pub default_export: bool,
    /// Evidence that prevents a definitive binding.
    pub uncertainty: Option<ResolutionGap>,
}
#[derive(Debug)]
/// An invocation or JSX component use.
pub struct Call {
    /// Token extent and lexical owner.
    pub site: Site,
    /// Spelling at the use site.
    pub callee: Box<str>,
    /// Evidence that prevents a definitive binding.
    pub uncertainty: Option<ResolutionGap>,
    /// JSX uses project as value references.
    pub component: bool,
}
#[derive(Debug)]
/// An explicit import, re-export or inclusion.
pub struct Import {
    /// Token extent and lexical owner.
    pub site: Site,
    /// Literal module path or package.
    pub module: Box<str>,
    /// Imported name before local renaming.
    pub original: Box<str>,
    /// Locally visible spelling.
    pub alias: Box<str>,
    /// Whether the module forwards this binding.
    pub reexport: bool,
    /// Type imports supply no value binding.
    pub type_only: bool,
    /// Whether the binding depends on the built-in CommonJS loader.
    pub require: bool,
}
#[derive(Debug)]
/// A lexical binding that can shadow a declaration.
pub struct Binding {
    /// Local spelling.
    pub name: Box<str>,
    /// Byte interval of visibility.
    pub scope: Range<usize>,
    /// Syntactically named receiver type if known.
    pub receiver: Option<Box<str>>,
}
#[derive(Default, Debug)]
/// Owned observations from one parse.
pub struct FileFacts {
    /// Declared package, empty for the default scope.
    pub package: Box<str>,
    /// Named definitions in source order.
    pub declarations: Vec<Declaration>,
    /// Potential calls, including unresolvable sites.
    pub calls: Vec<Call>,
    /// Explicit module dependencies.
    pub imports: Vec<Import>,
    /// Shadowing and receiver evidence.
    pub bindings: Vec<Binding>,
    /// Names introduced by preprocessing in this translation unit.
    pub macros: std::collections::BTreeSet<Box<str>>,
}
