//! Grammar selection and the crate's only tree-sitter parser.
//!
//! Every tree this crate produces is built here. A session reads the tree this
//! module handed it and never constructs a parser of its own, so "how many
//! times was this source parsed" is a question one module answers.

#[cfg(feature = "ts-svelte")]
use std::cell::Cell;
#[cfg(feature = "ts-svelte")]
use std::ops::ControlFlow;

#[cfg(feature = "ts-svelte")]
use ::tree_sitter::{ParseOptions, ParseState, Point};
use ::tree_sitter::{Parser, Tree};

use crate::language::SyntaxLanguage;
use crate::tree_sitter::session::ParsedSyntax;

/// Parse source code with the grammar for `language`.
///
/// Returns `None` when the language has no enabled grammar in this build and
/// when the parser itself fails. Never falls back to another grammar. A
/// recovered tree carrying error nodes is still a tree: this helper returns it.
pub fn parse(source: &[u8], language: SyntaxLanguage) -> Option<Tree> {
    parse_with(source, &grammar(language)?)
}

/// Why a component parse has no tree.
#[cfg(feature = "ts-svelte")]
pub(crate) enum ComponentRefusal {
    /// The parser gave none.
    NoTree,
    /// The parser read the source over and over, and was not let go on. It had
    /// met its first error by this byte, or had come this far without one.
    Reread(usize),
}

/// How much of a component the parser is handed at a time, in bytes.
#[cfg(feature = "ts-svelte")]
const PIECE: usize = 4096;

/// How many times over a component may be handed to the parser.
///
/// A component the grammar reads whole takes a few. At some tokens the grammar's
/// scan reads to the end of the source, and a component made of them costs its
/// length squared.
#[cfg(feature = "ts-svelte")]
const READS: usize = 64;

/// The pieces any component may take, so a short one with an error is read to
/// its end and refused at the place the tree states.
#[cfg(feature = "ts-svelte")]
const SPARE_PIECES: usize = 4096;

/// Parse a Svelte component with the Svelte grammar.
///
/// Not a [`SyntaxLanguage`]: a component names no language of its own, so no
/// path selects this grammar and no declaration recognizer answers for it.
/// [`crate::svelte::component`] is its one reader. It refuses a recovered tree,
/// so a parse stopped while it recovers loses nothing it would have kept.
#[cfg(feature = "ts-svelte")]
pub(crate) fn parse_component(source: &str) -> Result<Tree, ComponentRefusal> {
    let mut parser =
        parser_for(&tree_sitter_svelte_ng::LANGUAGE.into()).ok_or(ComponentRefusal::NoTree)?;
    let bytes = source.as_bytes();
    let allowed = SPARE_PIECES + READS * bytes.len().div_ceil(PIECE);
    let taken = Cell::new(0_usize);
    let mut first_error = None;
    let mut reached = 0;
    // Past what it may take, the source ends here. The parser asks to go on
    // only between its own steps, and one step may read the rest of the source
    // once for every byte of it.
    let mut piece = |offset: usize, _: Point| {
        taken.set(taken.get() + 1);
        let end = bytes.len().min(offset.saturating_add(PIECE));
        bytes
            .get(offset..end)
            .filter(|_| taken.get() <= allowed)
            .unwrap_or_default()
    };
    let mut progress = |state: &ParseState| {
        reached = state.current_byte_offset();
        if state.has_error() {
            first_error.get_or_insert(reached);
        }
        match taken.get() <= allowed {
            true => ControlFlow::Continue(()),
            false => ControlFlow::Break(()),
        }
    };
    let options = ParseOptions::new().progress_callback(&mut progress);
    let tree = parser.parse_with_options(&mut piece, None, Some(options));
    match taken.get() <= allowed {
        true => tree.ok_or(ComponentRefusal::NoTree),
        false => Err(ComponentRefusal::Reread(first_error.unwrap_or(reached))),
    }
}

/// Parse `source` with one linked grammar.
fn parse_with(source: &[u8], grammar: &::tree_sitter::Language) -> Option<Tree> {
    parser_for(grammar)?.parse(source, None)
}

/// A parser for one linked grammar.
fn parser_for(grammar: &::tree_sitter::Language) -> Option<Parser> {
    let mut parser = Parser::new();
    let selected = parser.set_language(grammar);
    // Not the absence `grammar` reports, which this build chose. A grammar it
    // did link failing to load is an ABI mismatch between that grammar and the
    // tree-sitter core, which is a build misconfiguration.
    debug_assert!(
        selected.is_ok(),
        "a linked grammar matches the tree-sitter ABI"
    );
    selected.ok()?;
    Some(parser)
}

/// Parse `source` into a [`ParsedSyntax`] session bound to that exact string.
///
/// One call is one parse. The returned session holds the tree beside the source
/// it was built from, so a caller that needs both structured detection and
/// declaration anchors asks the same session twice instead of parsing twice.
///
/// Returns `None` for the same two absences [`parse`] reports — a grammar this
/// build does not link, and a parser that produced no tree — and synthesizes no
/// fallback tree for either. A recovered tree carrying error nodes binds
/// normally; [`ParsedSyntax::has_errors`] reports it.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "ts-python")]
/// # {
/// use pedant_syntax::{Location, SourceUnitKind, SyntaxLanguage, tree_sitter::parse_bound};
///
/// let source = "def run():\n    import socket\n";
/// let parsed = parse_bound(source, SyntaxLanguage::Python).expect("a parse session");
///
/// assert!(!parsed.has_errors());
/// let anchor = parsed
///     .enclosing_unit_anchor(Location { line: 2, column: Some(5) })
///     .expect("the enclosing function");
/// assert_eq!(anchor.kind, SourceUnitKind::Function);
/// assert_eq!(anchor.name.as_deref(), Some("run"));
/// assert_eq!(anchor.start.line, 1);
/// # }
/// ```
pub fn parse_bound(source: &str, language: SyntaxLanguage) -> Option<ParsedSyntax<'_>> {
    let tree = parse(source.as_bytes(), language)?;
    Some(ParsedSyntax::bind(source, language, tree))
}

/// Whether this build links a grammar for `language`.
///
/// The one honest difference between "no parser here" and "the parser found
/// nothing": both leave [`parse_bound`] absent, and a caller that must not read
/// absence as "this source declares nothing" needs to tell them apart.
pub(crate) fn links_grammar(language: SyntaxLanguage) -> bool {
    grammar(language).is_some()
}

/// The enabled tree-sitter grammar for `language`, if this build has one.
///
/// Every variant names both arms — the grammar its feature enables and the
/// absence its feature leaves — so the match is exhaustive in every
/// configuration and a new [`SyntaxLanguage`] fails to compile here rather than
/// parsing as nothing.
fn grammar(language: SyntaxLanguage) -> Option<::tree_sitter::Language> {
    match language {
        // Rust parses through `syn`; it selects no grammar in any build.
        SyntaxLanguage::Rust => None,
        #[cfg(feature = "ts-csharp")]
        SyntaxLanguage::CSharp => Some(tree_sitter_c_sharp::LANGUAGE.into()),
        #[cfg(not(feature = "ts-csharp"))]
        SyntaxLanguage::CSharp => None,
        #[cfg(feature = "ts-java")]
        SyntaxLanguage::Java => Some(tree_sitter_java::LANGUAGE.into()),
        #[cfg(not(feature = "ts-java"))]
        SyntaxLanguage::Java => None,
        #[cfg(feature = "ts-hip")]
        SyntaxLanguage::Hip => Some(tree_sitter_cuda::LANGUAGE.into()),
        #[cfg(not(feature = "ts-hip"))]
        SyntaxLanguage::Hip => None,
        #[cfg(feature = "ts-cuda")]
        SyntaxLanguage::Cuda => Some(tree_sitter_cuda::LANGUAGE.into()),
        #[cfg(not(feature = "ts-cuda"))]
        SyntaxLanguage::Cuda => None,
        #[cfg(feature = "ts-cpp")]
        SyntaxLanguage::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        #[cfg(not(feature = "ts-cpp"))]
        SyntaxLanguage::Cpp => None,
        #[cfg(feature = "ts-python")]
        SyntaxLanguage::Python => Some(tree_sitter_python::LANGUAGE.into()),
        #[cfg(not(feature = "ts-python"))]
        SyntaxLanguage::Python => None,
        #[cfg(feature = "ts-javascript")]
        SyntaxLanguage::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(not(feature = "ts-javascript"))]
        SyntaxLanguage::JavaScript => None,
        #[cfg(feature = "ts-typescript")]
        SyntaxLanguage::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        #[cfg(feature = "ts-typescript")]
        SyntaxLanguage::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        #[cfg(not(feature = "ts-typescript"))]
        SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx => None,
        #[cfg(feature = "ts-go")]
        SyntaxLanguage::Go => Some(tree_sitter_go::LANGUAGE.into()),
        #[cfg(not(feature = "ts-go"))]
        SyntaxLanguage::Go => None,
        #[cfg(feature = "ts-bash")]
        SyntaxLanguage::Bash => Some(tree_sitter_bash::LANGUAGE.into()),
        #[cfg(not(feature = "ts-bash"))]
        SyntaxLanguage::Bash => None,
        #[cfg(feature = "ts-kotlin")]
        SyntaxLanguage::Kotlin => Some(tree_sitter_kotlin_codanna::LANGUAGE.into()),
        #[cfg(not(feature = "ts-kotlin"))]
        SyntaxLanguage::Kotlin => None,
    }
}
