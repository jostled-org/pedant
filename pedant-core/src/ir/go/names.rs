//! What a name in a Go file stands for, asked of the Go inventory.

use std::collections::BTreeMap;
use std::ops::Range;

use pedant_syntax::go::{
    GoBindingFact, GoDeclarationFact, GoDeclarationKind, GoFactSpan, GoFileFacts, GoImportForm,
    GoInitializerForm, GoReferenceFact, GoReferenceKind,
};
use pedant_syntax::tree_sitter::Node;

use crate::ir::IrSpan;

use super::known::Functions;

/// The inventory of one file, with each lookup the walk asks of it.
pub(super) struct Names<'f, 's> {
    facts: &'f GoFileFacts<'s>,
    /// Each import's path, by the name it binds.
    imports: BTreeMap<&'s str, &'s str>,
    /// The packages whose names this file writes bare.
    dots: Vec<&'s str>,
    /// Each package member this file declares, by name.
    members: BTreeMap<&'s str, &'f GoDeclarationFact<'s>>,
    /// Each method, by its type and its name.
    methods: BTreeMap<(&'s str, &'s str), &'f GoDeclarationFact<'s>>,
    /// Each name a scope inside the file binds, in source order.
    bindings: BTreeMap<&'s str, Vec<&'f GoBindingFact<'s>>>,
    /// Each call that names what it calls, by the bytes it covers.
    calls: BTreeMap<(usize, usize), &'f GoReferenceFact<'s>>,
}

impl<'f, 's> Names<'f, 's> {
    pub(super) fn new(facts: &'f GoFileFacts<'s>) -> Self {
        let mut bindings: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for binding in facts.bindings() {
            bindings.entry(binding.name()).or_default().push(binding);
        }
        let declarations = || facts.declarations().iter();
        Self {
            facts,
            imports: facts
                .imports()
                .iter()
                .filter_map(|import| Some((import.local_name()?, import.path())))
                .collect(),
            dots: facts
                .imports()
                .iter()
                .filter(|import| import.form() == GoImportForm::Dot)
                .map(|import| import.path())
                .collect(),
            members: declarations()
                .filter(|declared| is_member(declared.kind()))
                .map(|declared| (declared.name(), declared))
                .collect(),
            methods: declarations()
                .filter_map(|declared| {
                    Some((
                        (declared.receiver_type().name()?, declared.name()),
                        declared,
                    ))
                })
                .collect(),
            bindings,
            calls: facts
                .references()
                .iter()
                .filter(|reference| is_call(reference.kind()))
                .map(|reference| (edges(reference.span()), reference))
                .collect(),
        }
    }

    /// The call `node` states, if it names what it calls.
    pub(super) fn call(&self, node: Node<'_>) -> Option<&'f GoReferenceFact<'s>> {
        let bytes = node.byte_range();
        self.calls.get(&(bytes.start, bytes.end)).copied()
    }

    /// The nearest binding of `name` that a statement starting at byte `at`
    /// sees. A name that the statement binds itself is not one yet.
    ///
    /// The bindings of a name are in source order, so a binary search skips
    /// every one that starts at or after `at`.
    pub(super) fn binding(&self, name: &str, at: usize) -> Option<&'f GoBindingFact<'s>> {
        let all = self.bindings.get(name)?;
        let before = all.partition_point(|binding| binding.span().start_byte() < at);
        all.get(..before)?
            .iter()
            .rev()
            .find(|binding| self.reach(binding).contains(&at))
            .copied()
    }

    /// The bytes of the scope a binding belongs to.
    fn reach(&self, binding: &GoBindingFact<'s>) -> Range<usize> {
        usize::try_from(binding.scope())
            .ok()
            .and_then(|scope| self.facts.scopes().get(scope))
            .map_or(0..0, |scope| scope.span().byte_range())
    }

    /// The package member `name` is at byte `at`, if this file declares it and
    /// nothing nearer binds the name.
    pub(super) fn member(&self, name: &str, at: usize) -> Option<&'f GoDeclarationFact<'s>> {
        self.binding(name, at)
            .is_none()
            .then(|| self.members.get(name).copied())
            .flatten()
    }

    /// Whether `name` at byte `at` is one that Go itself declares.
    pub(super) fn is_predeclared(&self, name: &str, at: usize) -> bool {
        !self.members.contains_key(name) && self.binding(name, at).is_none()
    }

    /// Whether `qualifier.name`, or a bare `name` from a dot import, is one of
    /// `wanted` at byte `at`.
    pub(super) fn is_from(
        &self,
        wanted: Functions,
        (qualifier, name): (Option<&str>, &str),
        at: usize,
    ) -> bool {
        let names_it =
            |(path, names): &(&str, &[&str]), from: &str| *path == from && names.contains(&name);
        match qualifier {
            Some(package) => self.imports.get(package).is_some_and(|from| {
                wanted.iter().any(|row| names_it(row, from)) && self.binding(package, at).is_none()
            }),
            None => {
                self.dots
                    .iter()
                    .any(|from| wanted.iter().any(|row| names_it(row, from)))
                    && self.is_predeclared(name, at)
            }
        }
    }

    /// The method that `value.name` calls at byte `at`, if this file declares
    /// it and says what type `value` is.
    pub(super) fn method(
        &self,
        value: &str,
        name: &str,
        at: usize,
    ) -> Option<&'f GoDeclarationFact<'s>> {
        let owner = type_of(self.binding(value, at)?)?;
        self.methods.get(&(owner, name)).copied()
    }

    /// Where the file reads a name that holds what `recover` gave, in source
    /// order.
    pub(super) fn recovered(&self) -> Box<[usize]> {
        if !self.members.contains_key("recover") && !self.bindings.contains_key("recover") {
            return self
                .facts
                .references()
                .iter()
                .filter(|reference| reference.kind() == GoReferenceKind::Value)
                .filter(|reference| self.is_recovered(reference))
                .map(|reference| reference.span().start_byte())
                .collect();
        }
        Box::new([])
    }

    fn is_recovered(&self, reference: &GoReferenceFact<'s>) -> bool {
        self.binding(reference.name(), reference.span().start_byte())
            .and_then(|binding| binding.initializer())
            .is_some_and(|given| {
                given.form() == GoInitializerForm::Call
                    && given.qualifier().is_none()
                    && given.name() == "recover"
            })
    }

    /// The declaration that holds `reference`.
    pub(super) fn holder(
        &self,
        reference: &GoReferenceFact<'s>,
    ) -> Option<&'f GoDeclarationFact<'s>> {
        let held_by = usize::try_from(reference.declaration()?).ok()?;
        self.facts.declarations().get(held_by)
    }

    /// Whether the file belongs to a program and not to a library.
    pub(super) fn in_main(&self) -> bool {
        self.facts.package_name() == Some("main")
    }
}

fn is_member(kind: GoDeclarationKind) -> bool {
    use GoDeclarationKind as Kind;
    match kind {
        Kind::Function
        | Kind::Struct
        | Kind::Interface
        | Kind::DefinedType
        | Kind::TypeAlias
        | Kind::Constant
        | Kind::Variable => true,
        Kind::Method | Kind::Field | Kind::EmbeddedField | Kind::InterfaceMethod => false,
    }
}

pub(super) fn is_call(kind: GoReferenceKind) -> bool {
    matches!(kind, GoReferenceKind::Call | GoReferenceKind::QualifiedCall)
}

/// The name of the type, of this package, that a binding states or is given.
fn type_of<'s>(binding: &GoBindingFact<'s>) -> Option<&'s str> {
    if binding.type_qualifier().is_some() {
        return None;
    }
    let literal = || {
        binding
            .initializer()
            .filter(|given| given.form() != GoInitializerForm::Call && given.qualifier().is_none())
    };
    binding
        .type_name()
        .or_else(|| literal().map(|given| given.name()))
}

fn edges(span: GoFactSpan) -> (usize, usize) {
    let bytes = span.byte_range();
    (bytes.start, bytes.end)
}

/// A fact's start as every IR position states it.
pub(super) fn ir_span(span: GoFactSpan) -> IrSpan {
    IrSpan {
        line: span.start_line() + 1,
        column: span.start_column(),
    }
}
