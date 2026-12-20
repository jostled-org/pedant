//! The one walk that states a script's facts.

use pedant_syntax::tree_sitter::{Node, first_error, parse_bound, walk_levels};

use crate::ir::tree::{code_children, sole_child, unparenthesized};

use crate::ir::{CallableContents, IrSpan};

use super::around::Around;
use super::error::ScriptParseError;
use super::facts::{ScriptClass, ScriptControlFlow, ScriptFacts, ScriptFunction, ScriptSite};
use super::runes::{self, RuneFacts};
use super::{ScriptDialect, callables, legacy, nesting, sites, syntax};

/// Parse `source` as `dialect` and state its facts.
///
/// A tree the parser had to recover is refused with the position of its first
/// error: a recovered tree holds code the parser guessed at, and a check that
/// judged it would report what the author never wrote.
pub fn extract_script(
    source: &str,
    dialect: ScriptDialect,
) -> Result<ScriptFacts, ScriptParseError> {
    let walked = walk(source, dialect)?;
    Ok(walked.into_facts(dialect, source.lines().count(), &[], &[]))
}

/// What one walk over one tree found, before its caller decides which of it
/// to keep and where it sits.
#[derive(Debug, Default)]
pub(super) struct Walked {
    pub(super) control_flow: Vec<ScriptControlFlow>,
    pub(super) functions: Vec<ScriptFunction>,
    pub(super) contents: CallableContents,
    pub(super) classes: Vec<ScriptClass>,
    pub(super) sites: Vec<ScriptSite>,
    pub(super) runes: RuneFacts,
    /// Sites only a component's instance script and markup keep.
    pub(super) constructs: Vec<ScriptSite>,
    /// Whether the code is one string literal with no substitution, which
    /// `{@html}` can render without injecting anything.
    pub(super) literal: bool,
}

impl Walked {
    /// Move every recorded position through `at`.
    pub(super) fn relocate(&mut self, at: impl Fn(IrSpan) -> IrSpan) {
        for flow in &mut self.control_flow {
            flow.span = at(flow.span);
            flow.else_span = flow.else_span.map(&at);
        }
        let spans = self
            .functions
            .iter_mut()
            .map(|function| &mut function.span)
            .chain(self.classes.iter_mut().map(|class| &mut class.span))
            .chain(self.sites.iter_mut().map(|site| &mut site.span))
            .chain(self.constructs.iter_mut().map(|site| &mut site.span));
        spans.for_each(|span| *span = at(*span));
        self.runes.relocate(at);
    }

    /// Keep the functions `stays` accepts. What another one holds belongs to no
    /// function.
    pub(super) fn retain_functions(&mut self, stays: impl Fn(&ScriptFunction) -> bool) {
        let mut kept = 0;
        let numbers: Vec<Option<usize>> = self
            .functions
            .iter()
            .map(|function| {
                let number = stays(function).then_some(kept);
                kept += usize::from(number.is_some());
                number
            })
            .collect();
        self.functions.retain(stays);
        self.renumber(|number| numbers.get(number).copied().flatten());
    }

    /// Move every reference to a function through `at`.
    fn renumber(&mut self, at: impl Fn(usize) -> Option<usize>) {
        for flow in &mut self.control_flow {
            flow.containing_fn = flow.containing_fn.and_then(&at);
        }
        self.contents.renumber(at);
    }

    /// Take in another walk's findings.
    pub(super) fn absorb(&mut self, mut other: Self) {
        let first = self.functions.len();
        other.renumber(|number| Some(first + number));
        self.contents.absorb(other.contents);
        self.control_flow.extend(other.control_flow);
        self.functions.extend(other.functions);
        self.classes.extend(other.classes);
        self.sites.extend(other.sites);
        self.runes.absorb(other.runes);
        self.constructs.extend(other.constructs);
    }

    /// The facts, with the rune sites judged over everything walked and every
    /// site in source order. A plain script keeps no component construct.
    pub(super) fn into_facts(
        self,
        dialect: ScriptDialect,
        line_count: usize,
        bound: &[Box<str>],
        template: &[Box<str>],
    ) -> ScriptFacts {
        let mut found = self.sites;
        found.extend(runes::judge(&self.runes, bound, template));
        found.sort_by_key(|site| (site.span.line, site.span.column));
        ScriptFacts {
            dialect,
            line_count,
            control_flow: self.control_flow.into_boxed_slice(),
            functions: self.functions.into_boxed_slice(),
            contents: self.contents,
            classes: self.classes.into_boxed_slice(),
            sites: found.into_boxed_slice(),
        }
    }
}

/// Parse `source` as `dialect`, refuse a recovered tree, and walk it once.
pub(super) fn walk(source: &str, dialect: ScriptDialect) -> Result<Walked, ScriptParseError> {
    let parsed =
        parse_bound(source, dialect.syntax()).ok_or(ScriptParseError::NoTree { dialect })?;
    let root = parsed.root();
    if let Some(error) = first_error(root) {
        let start = error.start_position();
        return Err(ScriptParseError::Syntax {
            dialect,
            line: start.row + 1,
            column: start.column + 1,
        });
    }

    let bytes = source.as_bytes();
    let mut walked = Walked::default();
    let mut around = Around::new(root, bytes);
    walk_levels(root, |node, depth| {
        let holder = around.above_next(depth);
        let function = callables::function(node, holder, bytes);
        let number = function.as_ref().map(|_| walked.functions.len());
        walked.functions.extend(function);
        around.enter(node, depth, number);
        let control_flow = around
            .place()
            .and_then(|place| nesting::control_flow(node, place, around.function()));
        walked.control_flow.extend(control_flow);
        walked
            .contents
            .add(around.function(), syntax::part(node, bytes));
        walked.classes.extend(callables::class(node, holder, bytes));
        walked.sites.extend(sites::site(node, &around, bytes));
        walked.runes.visit(node, &around, bytes);
        walked.constructs.extend(legacy::construct(node, bytes));
    });
    walked.literal = is_one_literal(root);
    Ok(walked)
}

/// Whether a tree is one expression that is a string literal, quoted or a
/// template with no substitution.
fn is_one_literal(root: Node<'_>) -> bool {
    sole_child(root)
        .filter(|statement| statement.kind() == "expression_statement")
        .and_then(sole_child)
        .map(unparenthesized)
        .is_some_and(|expression| match expression.kind() {
            "string" => true,
            "template_string" => {
                code_children(expression).all(|part| part.kind() != "template_substitution")
            }
            _ => false,
        })
}
