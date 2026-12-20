//! Functions and methods, the types methods belong to, and what each body
//! holds.

use std::collections::BTreeMap;

use pedant_syntax::go::{
    GoDeclarationFact, GoDeclarationKind, GoFileFacts, GoReferenceKind, GoSignatureRole,
    GoSignatureTermFact,
};
use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::CallableContents;
use crate::ir::contents::Part;
use crate::ir::tree::{lines_of, sole_child, unparenthesized};

use super::facts::{GoCallable, GoType};
use super::known;
use super::names::{Names, ir_span, is_call};

/// The parameters and results of one declaration.
#[derive(Clone, Copy, Default)]
struct Terms {
    parameters: usize,
    results: usize,
}

/// Every function and method of one file, found as the walk meets them.
pub(super) struct Callables<'f, 's> {
    facts: &'f GoFileFacts<'s>,
    source: &'s [u8],
    /// The index of each callable's declaration, by the byte it starts at.
    declared: BTreeMap<usize, usize>,
    /// The terms of each declaration, by its index.
    terms: Vec<Terms>,
    found: Vec<GoCallable>,
    /// The declaration of each found callable.
    owners: Vec<usize>,
    types: BTreeMap<&'s str, GoType>,
}

impl<'f, 's> Callables<'f, 's> {
    pub(super) fn new(facts: &'f GoFileFacts<'s>, names: &Names<'_, 's>, source: &'s str) -> Self {
        let declared = facts
            .declarations()
            .iter()
            .enumerate()
            .filter(|(_, declared)| is_callable(declared.kind()))
            .map(|(index, declared)| (declared.span().start_byte(), index))
            .collect();
        Self {
            facts,
            source: source.as_bytes(),
            declared,
            terms: terms(facts, names),
            found: Vec::new(),
            owners: Vec::new(),
            types: BTreeMap::new(),
        }
    }

    /// Take in the callable `node` is, and give its number, if it is one.
    pub(super) fn visit(&mut self, node: Node<'_>) -> Option<usize> {
        if !matches!(node.kind(), "function_declaration" | "method_declaration") {
            return None;
        }
        let index = *self.declared.get(&node.start_byte())?;
        let declared = self.facts.declarations().get(index)?;
        let terms = self.terms.get(index).copied().unwrap_or_default();
        self.add_method(node, declared);
        self.owners.push(index);
        self.found.push(GoCallable {
            name: Box::from(declared.name()),
            span: ir_span(declared.span()),
            param_count: terms.parameters,
            states_result: terms.results > 0,
            body_line_count: node.child_by_field_name("body").map_or(0, lines_of),
        });
        self.found.len().checked_sub(1)
    }

    fn add_method(&mut self, node: Node<'_>, declared: &GoDeclarationFact<'s>) {
        let Some(name) = declared.receiver_type().name() else {
            return;
        };
        let receiver = declared
            .receiver()
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.facts.bindings().get(index))
            .map(|binding| binding.name());
        let owner = self.types.entry(name).or_insert_with(|| GoType {
            name: Box::from(name),
            span: ir_span(declared.span()),
            method_count: 0,
            forwarder_count: 0,
        });
        owner.method_count += 1;
        owner.forwarder_count +=
            usize::from(receiver.is_some_and(|receiver| forwards(node, receiver, self.source)));
    }

    /// The callables, what each holds, and the types their methods belong to.
    pub(super) fn into_facts(mut self) -> (Box<[GoCallable]>, CallableContents, Box<[GoType]>) {
        for declared in self.facts.declarations() {
            let owner = is_type(declared.kind())
                .then(|| self.types.get_mut(declared.name()))
                .flatten();
            if let Some(owner) = owner {
                owner.span = ir_span(declared.span());
            }
        }
        let contents = self.contents();
        (
            self.found.into_boxed_slice(),
            contents,
            self.types.into_values().collect(),
        )
    }

    /// The calls, the bindings, and the named types of each callable.
    fn contents(&self) -> CallableContents {
        let mut numbers = vec![None; self.facts.declarations().len()];
        for (number, owner) in self.owners.iter().enumerate() {
            if let Some(slot) = numbers.get_mut(*owner) {
                *slot = Some(number);
            }
        }
        let number = |declaration: Option<u32>| {
            let index = usize::try_from(declaration?).ok()?;
            numbers.get(index).copied().flatten()
        };
        let mut contents = CallableContents::default();
        for reference in self.facts.references() {
            let part = match reference.kind() {
                kind if is_call(kind) => Some(Part::Call(reference.name())),
                GoReferenceKind::Type => Some(Part::TypeName(reference.name())),
                _ => None,
            };
            contents.add(number(reference.declaration()), part);
        }
        for binding in self.facts.bindings() {
            contents.add(number(binding.declaration()), Some(Part::Binding));
        }
        contents
    }
}

fn is_callable(kind: GoDeclarationKind) -> bool {
    matches!(
        kind,
        GoDeclarationKind::Function | GoDeclarationKind::Method
    )
}

fn is_type(kind: GoDeclarationKind) -> bool {
    matches!(
        kind,
        GoDeclarationKind::Struct
            | GoDeclarationKind::Interface
            | GoDeclarationKind::DefinedType
            | GoDeclarationKind::TypeAlias
    )
}

/// How many parameters and results each declaration states.
fn terms(facts: &GoFileFacts<'_>, names: &Names<'_, '_>) -> Vec<Terms> {
    let mut terms = vec![Terms::default(); facts.declarations().len()];
    for term in facts.signature_terms() {
        let held = usize::try_from(term.declaration())
            .ok()
            .and_then(|index| terms.get_mut(index));
        match (held, term.role()) {
            (Some(held), GoSignatureRole::Result) => held.results += 1,
            (Some(held), GoSignatureRole::Parameter) => {
                held.parameters += usize::from(!is_leading_context(term, names));
            }
            (None, _) => {}
        }
    }
    terms
}

/// Whether a parameter is the context that Go puts first by convention. A
/// signature stands where no local name can hide the import.
fn is_leading_context(term: &GoSignatureTermFact<'_>, names: &Names<'_, '_>) -> bool {
    let named = term
        .type_name()
        .filter(|_| term.position() == 0 && !term.variadic() && !term.pointer());
    named.is_some_and(|name| names.is_from(known::CONTEXT, (term.type_qualifier(), name), 0))
}

/// Whether the one statement of a method's body is one call on a field of its
/// receiver.
fn forwards(method: Node<'_>, receiver: &str, source: &[u8]) -> bool {
    let statement = method
        .child_by_field_name("body")
        .and_then(sole_child)
        .and_then(sole_child);
    let given = match statement.map(|statement| (statement.kind(), statement)) {
        Some(("return_statement", returned)) => sole_child(returned).and_then(sole_child),
        Some(("expression_statement", run)) => sole_child(run),
        _ => None,
    };
    given
        .map(unparenthesized)
        .filter(|call| call.kind() == "call_expression")
        .and_then(|call| call.child_by_field_name("function"))
        .and_then(|callee| callee.child_by_field_name("operand"))
        .and_then(|field| field.child_by_field_name("operand"))
        .is_some_and(|owner| node_text(owner, source) == receiver)
}
