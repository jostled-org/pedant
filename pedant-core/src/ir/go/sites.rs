//! The single places the Go checks judge.

use pedant_syntax::go::GoReferenceFact;
use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{children, span_of};

use super::discards::discarded;
use super::facts::{GoSite, GoSiteKind};
use super::goroutines::Goroutine;
use super::known;
use super::loops::Loops;
use super::names::Names;
use super::panics::Panics;

/// The longest callee a message spells out.
const LONGEST_SPELLING: usize = 60;

/// A function literal around the node under visit.
struct Literal {
    depth: usize,
    /// Whether a `defer` runs it.
    deferred: bool,
}

/// The sites of one file, found as the walk meets them.
pub(super) struct Sites<'f, 's> {
    names: Names<'f, 's>,
    source: &'s [u8],
    loops: Loops<'s>,
    panics: Panics,
    goroutines: Vec<Goroutine>,
    literals: Vec<Literal>,
    /// The first byte of the function literal the last `defer` runs.
    deferred: Option<usize>,
    found: Vec<GoSite>,
}

impl<'f, 's> Sites<'f, 's> {
    pub(super) fn new(names: Names<'f, 's>, source: &'s str) -> Self {
        Self {
            panics: Panics::new(&names),
            names,
            source: source.as_bytes(),
            loops: Loops::new(source.as_bytes()),
            goroutines: Vec::new(),
            literals: Vec::new(),
            deferred: None,
            found: Vec::new(),
        }
    }

    /// Take in `node`, at `depth` under `holder`.
    pub(super) fn visit(&mut self, node: Node<'_>, depth: usize, holder: Option<Node<'_>>) {
        while self
            .literals
            .last()
            .is_some_and(|literal| literal.depth >= depth)
        {
            self.literals.pop();
        }
        let is_call = node.kind() == "call_expression";
        let ends = is_call && self.ends(node);
        self.loops.visit(node, depth, holder, ends);
        match node.kind() {
            "func_literal" => self.literals.push(Literal {
                depth,
                deferred: self.deferred == Some(node.start_byte()),
            }),
            "defer_statement" => self.deferred = deferred_literal(node),
            "go_statement" => self
                .goroutines
                .extend(Goroutine::started(node, &self.names)),
            "field_declaration" => self.add_contexts(node),
            "call_expression" => self.add_panic(node),
            "assignment_statement"
            | "short_var_declaration"
            | "var_spec"
            | "expression_statement" => self.add_discards(node),
            _ => {}
        }
    }

    /// Every site, in source order.
    pub(super) fn into_facts(mut self) -> Box<[GoSite]> {
        let stuck = self.loops.into_stuck();
        self.found.extend(
            self.goroutines
                .into_iter()
                .filter_map(|started| started.into_site(&stuck)),
        );
        self.found
            .sort_by_key(|site| (site.span.line, site.span.column));
        self.found.into_boxed_slice()
    }

    /// Whether a call ends the goroutine that runs it.
    fn ends(&self, call: Node<'_>) -> bool {
        let at = call.start_byte();
        Panics::is_panic(call, &self.names)
            || self.names.call(call).is_some_and(|called| {
                let name = (called.qualifier(), called.name());
                self.names.is_from(known::TERMINAL, name, at)
            })
    }

    fn add_panic(&mut self, call: Node<'_>) {
        if Panics::is_panic(call, &self.names) && self.panics.surprises_caller(call, &self.names) {
            self.found.push(GoSite {
                kind: GoSiteKind::LibraryPanic,
                span: span_of(call),
                detail: Box::from("panic"),
            });
        }
    }

    fn add_discards(&mut self, statement: Node<'_>) {
        let in_deferred = self.literals.last().is_some_and(|literal| literal.deferred);
        let dropped = discarded(statement, &self.names, self.source);
        let judged = dropped.into_iter().filter(|call| {
            let closes = self
                .names
                .call(*call)
                .is_some_and(|called| called.name() == "Close");
            !(in_deferred && closes)
        });
        let sites: Vec<GoSite> = judged
            .map(|call| GoSite {
                kind: GoSiteKind::DiscardedError,
                span: span_of(statement),
                detail: Box::from(self.spelling(call)),
            })
            .collect();
        self.found.extend(sites);
    }

    /// How a message names what `call` calls: as the source does, or by the
    /// last name when that is long.
    fn spelling(&self, call: Node<'_>) -> &'s str {
        let written = call
            .child_by_field_name("function")
            .filter(|callee| callee.kind() != "func_literal")
            .map(|callee| node_text(callee, self.source))
            .filter(|callee| callee.len() <= LONGEST_SPELLING && !callee.contains('\n'));
        written
            .or_else(|| self.names.call(call).map(GoReferenceFact::name))
            .unwrap_or("func")
    }

    /// Each field of type `context.Context` that `field` declares.
    fn add_contexts(&mut self, field: Node<'_>) {
        let Some(name) = self.context_type(field) else {
            return;
        };
        let named: Vec<Node<'_>> = children(field)
            .filter(|child| child.kind() == "field_identifier")
            .collect();
        let found = match named.is_empty() {
            true => vec![(span_of(field), name)],
            false => named
                .into_iter()
                .map(|name| (span_of(name), node_text(name, self.source)))
                .collect(),
        };
        self.found
            .extend(found.into_iter().map(|(span, name)| GoSite {
                kind: GoSiteKind::StoredContext,
                span,
                detail: Box::from(name),
            }));
    }

    /// The name of a field's type, if it is `context.Context` or a pointer to
    /// it.
    fn context_type(&self, field: Node<'_>) -> Option<&'s str> {
        let mut written = field.child_by_field_name("type")?;
        while written.kind() == "pointer_type" {
            written = written.named_child(0)?;
        }
        let text = |part: Node<'_>| node_text(part, self.source);
        let (package, name) = match written.kind() {
            "qualified_type" => (
                written.child_by_field_name("package").map(text),
                text(written.child_by_field_name("name")?),
            ),
            "type_identifier" => (None, text(written)),
            _ => return None,
        };
        self.names
            .is_from(known::CONTEXT, (package, name), field.start_byte())
            .then_some(name)
    }
}

/// The first byte of the function literal that a `defer` runs.
fn deferred_literal(statement: Node<'_>) -> Option<usize> {
    children(statement)
        .find_map(|call| call.child_by_field_name("function"))
        .filter(|callee| callee.kind() == "func_literal")
        .map(|literal| literal.start_byte())
}
