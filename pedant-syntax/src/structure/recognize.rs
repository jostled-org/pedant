//! Which grammar nodes state a logical structure, and what they state.
//!
//! One table per language row of the structure contract, and the only one in
//! this crate: the enclosing-unit recognizer reads these same tables and
//! narrows them to the kinds the unit model declares, so no grammar node kind
//! is written down twice. Kotlin's table sits in `structure::kotlin`, because
//! its rows read a declaration's context as well as its kind;
//! [`crate::structure::recognize::Recognizer`] is still the one route to it.
//! How far a decorated or exported declaration's text reaches is stated here
//! once too, and every reader takes that one answer.

use std::ops::Range;

use pedant_types::StructureKind;

use crate::language::SyntaxLanguage;
use crate::span::LineSpan;
use crate::structure::builder::lines_between;
use crate::tree_sitter::Node;

/// One recognized structure: what it declares, the text it returns, the lines
/// that text covers, the node naming it, and whether that text holds a body.
///
/// The lines travel with the bytes because the grammar already reported them. A
/// reader that resolved them afterwards would index a line table this crate
/// would have to build over the whole source first, and would then have to
/// rediscover which node the widened range opens at.
///
/// The body travels with them for the same reason the ranges do: it is a fact
/// about a grammar node, and the enclosing-unit reader needs it to decide
/// whether the recognized text is a declaration a caller can be handed. Carried
/// as a value rather than left for that reader to derive, because deriving it
/// meant writing a node kind down a second time, outside the table — and a
/// grammar rename would then break the narrowing in silence instead of failing
/// at the row that names the kind.
pub(crate) struct Recognized<'tree> {
    pub(crate) kind: StructureKind,
    pub(crate) bytes: Range<usize>,
    pub(crate) lines: LineSpan,
    pub(crate) name: Option<Node<'tree>>,
    /// Whether the returned text holds what the declaration defines, rather
    /// than a signature that stops before it.
    pub(crate) body: bool,
}

/// The byte and line extent of the text opening at `from` and closing at `to`.
///
/// One reading of how far a declaration reaches, in both dimensions at once, so
/// a widened range and the lines beside it cannot name different text.
/// Visible to the Kotlin table beside it, which reads extents the same way.
pub(super) fn extent(from: Node<'_>, to: Node<'_>) -> (Range<usize>, LineSpan) {
    let end = to.end_position();
    (
        from.start_byte()..to.end_byte(),
        lines_between(from.start_position().row, end.row, end.column),
    )
}

/// The table, applied along one walk of one tree.
///
/// A row reads a node's context as well as its kind: the class that owns a
/// method, the export that holds a class, the decorators ahead of it. The walk
/// passed all of that on its way down, so it is carried here. Asking the node
/// costs its whole depth instead, because a parent or sibling lookup walks down
/// from the root, and a source may nest as deep as it is long.
pub(crate) struct Recognizer<'tree> {
    language: SyntaxLanguage,
    /// The node under visit, last, and every node that holds it.
    open: Vec<Node<'tree>>,
    #[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
    openings: Openings<'tree>,
    #[cfg(feature = "ts-kotlin")]
    scopes: crate::structure::kotlin::Scopes,
}

impl<'tree> Recognizer<'tree> {
    /// A recognizer for a walk from `root`, which itself states nothing.
    pub(crate) fn over(root: Node<'tree>, language: SyntaxLanguage) -> Self {
        let mut recognizer = Self {
            language,
            open: Vec::new(),
            #[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
            openings: Default::default(),
            #[cfg(feature = "ts-kotlin")]
            scopes: Default::default(),
        };
        recognizer.enter(root, 0);
        recognizer
    }

    /// The structure `node` states, if any.
    ///
    /// The walk hands over every node beneath the root, a parent before its
    /// children and siblings in source order, at its level: a child of the root
    /// is at 1.
    pub(crate) fn visit(&mut self, node: Node<'tree>, depth: usize) -> Option<Recognized<'tree>> {
        self.enter(node, depth);
        self.recognize(node)
    }

    /// Leave every node at `depth` or below, and hold `node` there.
    fn enter(&mut self, node: Node<'tree>, depth: usize) {
        self.open.truncate(depth);
        self.open.push(node);
        #[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
        self.openings.enter(node, depth);
        #[cfg(feature = "ts-kotlin")]
        self.scopes.enter(node.kind(), depth);
    }

    /// The node `levels` above the one under visit.
    #[cfg(any(feature = "ts-python", feature = "ts-kotlin"))]
    fn ancestor(&self, levels: usize) -> Option<Node<'tree>> {
        self.open.iter().rev().nth(levels).copied()
    }

    /// The row for the node under visit, if its language states one.
    ///
    /// Every variant names both arms — the table its feature enables and the
    /// absence its feature leaves — so the match is exhaustive in every
    /// configuration and a new [`SyntaxLanguage`] fails to compile here rather
    /// than recognizing nothing.
    fn recognize(&self, node: Node<'tree>) -> Option<Recognized<'tree>> {
        match self.language {
            // Rust has no grammar here; its structures come from
            // `structure::rust`.
            SyntaxLanguage::Rust => None,
            SyntaxLanguage::Cpp
            | SyntaxLanguage::Cuda
            | SyntaxLanguage::Hip
            | SyntaxLanguage::Java
            | SyntaxLanguage::CSharp => super::compiled::declaration(node, self.language),
            // Go declarations belong to `GoFileFacts`, which `structure::go`
            // projects, so no Go node is recognized here in any configuration.
            SyntaxLanguage::Go => None,
            #[cfg(feature = "ts-python")]
            SyntaxLanguage::Python => python(node, self.ancestor(1), self.ancestor(2)),
            #[cfg(not(feature = "ts-python"))]
            SyntaxLanguage::Python => None,
            #[cfg(feature = "ts-javascript")]
            SyntaxLanguage::JavaScript => javascript(node, &self.openings),
            #[cfg(not(feature = "ts-javascript"))]
            SyntaxLanguage::JavaScript => None,
            #[cfg(feature = "ts-typescript")]
            SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx => typescript(node, &self.openings),
            #[cfg(not(feature = "ts-typescript"))]
            SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx => None,
            #[cfg(feature = "ts-bash")]
            SyntaxLanguage::Bash => bash(node),
            #[cfg(not(feature = "ts-bash"))]
            SyntaxLanguage::Bash => None,
            #[cfg(feature = "ts-kotlin")]
            SyntaxLanguage::Kotlin => {
                crate::structure::kotlin::recognize(node, self.ancestor(1)?, &self.scopes)
            }
            #[cfg(not(feature = "ts-kotlin"))]
            SyntaxLanguage::Kotlin => None,
        }
    }
}

/// Where each open node of a JavaScript or TypeScript walk opens: at the first
/// decorator of the run right before it, or at the node itself.
///
/// The node under visit is last, after every node that holds it.
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
#[derive(Default)]
struct Openings<'t>(Vec<Opening<'t>>);

/// One open node, and the node its text opens at.
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
#[derive(Clone, Copy)]
struct Opening<'t> {
    node: Node<'t>,
    from: Node<'t>,
}

#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
impl<'t> Openings<'t> {
    /// Leave every node at `depth` or below, and hold `node` there.
    ///
    /// The last node held at `depth` is `node`'s preceding sibling, if it has
    /// one, so a decorator hands the start of its run on from there.
    fn enter(&mut self, node: Node<'t>, depth: usize) {
        let from = match self.0.get(depth) {
            Some(before) if before.node.kind() == "decorator" => before.from,
            _ => node,
        };
        self.0.truncate(depth);
        self.0.push(Opening { node, from });
    }

    /// The nodes the returned text of the declaration under visit opens at and
    /// closes at.
    ///
    /// The grammar states a declaration's modifiers outside the declaration node
    /// itself, so the bare node loses text every other backend keeps — Python
    /// widens to `decorated_definition`, Go to `type_declaration`, and a Rust span
    /// already covers its attributes. Two shapes need widening:
    ///
    /// - An `export_statement` introduces the declaration, so `export`,
    ///   `export default`, and any decorator the statement holds open the text.
    /// - A decorator on a class member is a preceding sibling inside the
    ///   `class_body` rather than a child, so the text opens at the first of the
    ///   run. A bare class states its decorators as children and needs neither.
    ///
    /// The pair rather than a byte range, because both readers of this answer want
    /// the lines the text covers as well as the bytes, and the grammar already
    /// reports each node's position: returning the range alone would leave the
    /// caller to rediscover which nodes the widened extent runs between.
    ///
    /// The extent can be wider than the node, and selection compares byte length,
    /// so an inner `method_definition` still beats the class that exports it.
    fn declared_bounds(&self) -> Option<(Node<'t>, Node<'t>)> {
        let mut open = self.0.iter().rev();
        let own = open.next()?;
        let outer = open
            .next()
            .filter(|holder| holder.node.kind() == "export_statement")
            .unwrap_or(own);
        Some((outer.from, outer.node))
    }
}

/// Whether `language` states its whole source as one module structure.
///
/// A Python or ECMAScript file is a module the source declares no node for, so
/// the inventory states it from the file itself. Rust names its modules with
/// `mod` items, Go names its package with a clause and Kotlin with a header,
/// and Bash declares neither.
pub(super) fn source_is_a_module(language: SyntaxLanguage) -> bool {
    match language {
        SyntaxLanguage::Python
        | SyntaxLanguage::JavaScript
        | SyntaxLanguage::TypeScript
        | SyntaxLanguage::Tsx => true,
        SyntaxLanguage::Rust
        | SyntaxLanguage::Go
        | SyntaxLanguage::Bash
        | SyntaxLanguage::Cpp
        | SyntaxLanguage::Cuda
        | SyntaxLanguage::Hip
        | SyntaxLanguage::Java
        | SyntaxLanguage::CSharp
        | SyntaxLanguage::Kotlin => false,
    }
}

/// One structure covering exactly `node`, named by `namer`'s `name` field.
///
/// Every Python and Bash form this table recognizes writes what it defines:
/// neither grammar states a bodiless declaration these rows name.
#[cfg(any(feature = "ts-python", feature = "ts-bash"))]
fn named<'tree>(node: Node<'tree>, kind: StructureKind, namer: Node<'tree>) -> Recognized<'tree> {
    let (bytes, lines) = extent(node, node);
    Recognized {
        kind,
        bytes,
        lines,
        name: namer.child_by_field_name("name"),
        body: true,
    }
}

/// Python: functions, async functions, classes, and the decorated form of
/// either.
#[cfg(feature = "ts-python")]
fn python<'tree>(
    node: Node<'tree>,
    parent: Option<Node<'_>>,
    grandparent: Option<Node<'_>>,
) -> Option<Recognized<'tree>> {
    let inner = crate::extract::ts::python_inner(node, parent)?;
    let owned_by_class = crate::extract::ts::owner_is_class(grandparent);
    let kind = python_kind(inner.kind(), owned_by_class)?;
    Some(named(node, kind, inner))
}

/// What one Python definition declares, given whether a class body owns it.
///
/// The ownership answer is read from the extraction backend rather than
/// re-derived, so the two readers cannot disagree about which `def` is a
/// method.
#[cfg(feature = "ts-python")]
fn python_kind(inner: &str, owned_by_class: bool) -> Option<StructureKind> {
    match (inner, owned_by_class) {
        ("class_definition", _) => Some(StructureKind::Class),
        ("function_definition", true) => Some(StructureKind::Method),
        ("function_definition", false) => Some(StructureKind::Function),
        _ => None,
    }
}

/// JavaScript: declared functions and generators, classes, methods, and
/// declared fields.
#[cfg(feature = "ts-javascript")]
fn javascript<'tree>(node: Node<'tree>, openings: &Openings<'tree>) -> Option<Recognized<'tree>> {
    // Every declaration the base grammar states here writes its body.
    js_structure(node, script_kind(node)?, true, openings)
}

/// One ECMAScript-family structure: the widened range, the kind its grammar
/// node names, the node that names it, and whether its text holds a body.
///
/// The one tail the JavaScript and TypeScript tables share, so the two cannot
/// disagree about how far a structure's text reaches or which child names it.
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
fn js_structure<'tree>(
    node: Node<'tree>,
    kind: StructureKind,
    body: bool,
    openings: &Openings<'tree>,
) -> Option<Recognized<'tree>> {
    let (from, to) = openings.declared_bounds()?;
    let (from, to) = match node.kind() {
        "variable_declarator" if node.parent()?.named_child_count() == 1 => {
            let declaration = node.parent()?;
            let outer = declaration
                .parent()
                .filter(|n| n.kind() == "export_statement")
                .unwrap_or(declaration);
            (outer, outer)
        }
        _ => (from, to),
    };
    let (bytes, lines) = extent(from, to);
    // A class field is named by its `property`; every other form by its `name`.
    // One lookup with a fallback rather than a second kind table, because the
    // two field spellings differ only in that word.
    let name = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("property"));
    Some(Recognized {
        kind,
        bytes,
        lines,
        name,
        body,
    })
}

/// The JavaScript structure set, shared with TypeScript and TSX.
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
fn javascript_kind(kind: &str) -> Option<StructureKind> {
    match kind {
        "function_declaration" | "generator_function_declaration" => Some(StructureKind::Function),
        "method_definition" => Some(StructureKind::Method),
        "class_declaration" => Some(StructureKind::Class),
        "field_definition" => Some(StructureKind::Field),
        _ => None,
    }
}

/// TypeScript and TSX add interfaces, type aliases, enums, namespaces, abstract
/// classes, declared fields, and members declared without bodies.
#[cfg(feature = "ts-typescript")]
fn typescript<'tree>(node: Node<'tree>, openings: &Openings<'tree>) -> Option<Recognized<'tree>> {
    let (kind, body) =
        typescript_kind(node.kind()).or_else(|| script_kind(node).map(|kind| (kind, true)))?;
    js_structure(node, kind, body, openings)
}

/// What one TypeScript node declares, and whether its text holds a body.
///
/// The two facts sit in one row because both are read off the node kind, and
/// this is the one place a TypeScript node kind is written down. `abstract
/// run(): number;` is the row this pair exists for: the type declares a method,
/// so the structure is a method, but the text stops at the semicolon.
#[cfg(feature = "ts-typescript")]
fn typescript_kind(kind: &str) -> Option<(StructureKind, bool)> {
    match kind {
        "abstract_class_declaration" => Some((StructureKind::Class, true)),
        "interface_declaration" => Some((StructureKind::Interface, true)),
        "type_alias_declaration" => Some((StructureKind::TypeAlias, true)),
        "enum_declaration" => Some((StructureKind::Enum, true)),
        // `namespace X {}` and the legacy `module X {}` are one construct with
        // two spellings; the model states no namespace of its own, so both are
        // the module they open.
        "internal_module" | "module" => Some((StructureKind::Module, true)),
        "public_field_definition" => Some((StructureKind::Field, true)),
        "abstract_method_signature" => Some((StructureKind::Method, false)),
        "method_signature" => Some((StructureKind::Method, false)),
        "property_signature" => Some((StructureKind::Field, false)),
        other => Some((javascript_kind(other)?, true)),
    }
}

/// Bash: function definitions, with or without the `function` keyword.
#[cfg(feature = "ts-bash")]
fn bash(node: Node<'_>) -> Option<Recognized<'_>> {
    match node.kind() {
        "function_definition" => Some(named(node, StructureKind::Function, node)),
        _ => None,
    }
}

#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
fn script_kind(node: Node<'_>) -> Option<StructureKind> {
    match node.kind() {
        "variable_declarator"
            if matches!(
                node.child_by_field_name("value")?.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            ) =>
        {
            Some(StructureKind::Function)
        }
        "function_signature" => Some(StructureKind::Function),
        other => javascript_kind(other),
    }
}
