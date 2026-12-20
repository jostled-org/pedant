//! What a script's runes declare and what it writes, for the checks that judge
//! the two together: a write to a prop declared without `$bindable()`, and
//! primitive `$state` that nothing writes.
//!
//! The walk records; [`judge`] decides once every region of a component, or
//! the whole of a module, is in, because a write in markup answers for a
//! declaration in the script.

use std::collections::BTreeSet;

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::IrSpan;
use crate::ir::tree::{code_children, span_of};

use super::around::Around;
use super::facts::{ScriptSite, ScriptSiteKind};
use super::syntax::{callee_text, first_argument, is_function};

/// The expressions whose value is always a primitive, which nothing can change
/// in place: literals, template literals, and unary results such as `-1`.
const PRIMITIVES: &[&str] = &[
    "number",
    "string",
    "template_string",
    "true",
    "false",
    "null",
    "undefined",
    "unary_expression",
];

/// The declaration kinds whose declarators bind names in a block.
const DECLARATIONS: &[&str] = &["lexical_declaration", "variable_declaration"];

/// A name, and where it is stated.
#[derive(Debug, Clone)]
pub(super) struct Named {
    name: Box<str>,
    span: IrSpan,
}

/// One prop `$props()` declares, by its local name.
#[derive(Debug, Clone)]
struct Prop {
    name: Box<str>,
    bindable: bool,
}

/// An assignment or update of a name, and whether a nearer declaration of the
/// same name takes it.
#[derive(Debug, Clone)]
struct Write {
    named: Named,
    shadowed: bool,
}

/// What one tree's runes declare and what it writes.
#[derive(Debug, Default)]
pub(super) struct RuneFacts {
    props: Vec<Prop>,
    states: Vec<Named>,
    writes: Vec<Write>,
    /// Every name a declarator or a parameter binds, wherever it sits.
    declared: Vec<Box<str>>,
}

impl RuneFacts {
    /// Record what `node` declares or writes, where `around` stands at it.
    pub(super) fn visit(&mut self, node: Node<'_>, around: &Around<'_, '_>, source: &[u8]) {
        if node.kind() == "variable_declarator" {
            self.declarator(node, source);
        }
        if is_function(node) {
            let parameters = parameter_parts(node);
            self.declared
                .extend(names_in(parameters, source).into_iter().map(Box::from));
        }
        if let Some(target) = written_target(node) {
            self.write_targets(target, around, source);
        }
    }

    /// The names this tree's declarators and parameters bind.
    pub(super) fn declared(&self) -> &[Box<str>] {
        &self.declared
    }

    /// Move every recorded position through `at`.
    pub(super) fn relocate(&mut self, at: impl Fn(IrSpan) -> IrSpan) {
        let named = self
            .states
            .iter_mut()
            .chain(self.writes.iter_mut().map(|write| &mut write.named));
        named.for_each(|named| named.span = at(named.span));
    }

    /// Take in another tree's facts.
    pub(super) fn absorb(&mut self, other: Self) {
        self.props.extend(other.props);
        self.states.extend(other.states);
        self.writes.extend(other.writes);
        self.declared.extend(other.declared);
    }

    fn declarator(&mut self, node: Node<'_>, source: &[u8]) {
        let Some(pattern) = node.child_by_field_name("name") else {
            return;
        };
        self.declared
            .extend(names_in(vec![pattern], source).into_iter().map(Box::from));
        let Some(value) = node.child_by_field_name("value") else {
            return;
        };
        match callee_text(value, source) {
            Some("$props") => self.props.extend(props_in(pattern, source)),
            Some("$state" | "$state.raw") => {
                self.states.extend(primitive_state(pattern, value, source))
            }
            _ => {}
        }
    }

    /// Record a write to each name in `target`. A nearer declaration that binds
    /// the name is open around the write.
    fn write_targets(&mut self, target: Node<'_>, around: &Around<'_, '_>, source: &[u8]) {
        let names = match target.kind() {
            "identifier" => vec![target],
            "array_pattern" | "object_pattern" => pattern_names(vec![target]),
            _ => Vec::new(),
        };
        let writes = names.into_iter().map(|name| {
            let text = node_text(name, source);
            Write {
                shadowed: around.binds(text),
                named: Named {
                    name: text.into(),
                    span: span_of(name),
                },
            }
        });
        self.writes.extend(writes);
    }
}

/// The sites a whole component or module states once every tree is in.
///
/// `bound` names what markup writes through a `bind:` directive, which no
/// assignment states. `template` names what a template block declares; a
/// write to one of them may be to the block's own name, so it never counts as
/// a write to a prop.
pub(super) fn judge(
    facts: &RuneFacts,
    bound: &[Box<str>],
    template: &[Box<str>],
) -> Vec<ScriptSite> {
    let template: BTreeSet<&str> = template.iter().map(|name| &**name).collect();
    let fixed: BTreeSet<&str> = facts
        .props
        .iter()
        .filter(|prop| !prop.bindable)
        .map(|prop| &*prop.name)
        .collect();
    let unbindable = facts
        .writes
        .iter()
        .filter(|write| !write.shadowed)
        .filter(|write| {
            let name = &*write.named.name;
            fixed.contains(name) && !template.contains(name)
        })
        .map(|write| site(ScriptSiteKind::UnbindablePropWrite, &write.named));
    let written: BTreeSet<&str> = facts
        .writes
        .iter()
        .map(|write| &write.named.name)
        .chain(bound)
        .map(|name| &**name)
        .collect();
    let unwritten = facts
        .states
        .iter()
        .filter(|state| !written.contains(&*state.name))
        .map(|state| site(ScriptSiteKind::UnwrittenState, state));
    unbindable.chain(unwritten).collect()
}

fn site(kind: ScriptSiteKind, named: &Named) -> ScriptSite {
    ScriptSite {
        kind,
        span: named.span,
        detail: Some(named.name.clone()),
    }
}

/// The expression an assignment or an update writes.
fn written_target(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => {
            node.child_by_field_name("left")
        }
        "update_expression" => node.child_by_field_name("argument"),
        _ => None,
    }
}

/// The props an object pattern takes from `$props()`. A rest element takes
/// the props no one named, and is no prop of its own.
fn props_in(pattern: Node<'_>, source: &[u8]) -> Vec<Prop> {
    if pattern.kind() != "object_pattern" {
        return Vec::new();
    }
    code_children(pattern)
        .filter_map(|entry| prop(entry, source))
        .collect()
}

fn prop(entry: Node<'_>, source: &[u8]) -> Option<Prop> {
    let (local, default) = match entry.kind() {
        "shorthand_property_identifier_pattern" => (entry, None),
        "object_assignment_pattern" => (
            entry.child_by_field_name("left")?,
            entry.child_by_field_name("right"),
        ),
        "pair_pattern" => local_and_default(entry.child_by_field_name("value")?)?,
        _ => return None,
    };
    Some(Prop {
        name: node_text(local, source).into(),
        bindable: default.is_some_and(|value| callee_text(value, source) == Some("$bindable")),
    })
}

/// The local name of `{ key: local }` or `{ key: local = default }`.
fn local_and_default(value: Node<'_>) -> Option<(Node<'_>, Option<Node<'_>>)> {
    match value.kind() {
        "identifier" => Some((value, None)),
        "assignment_pattern" => Some((
            value.child_by_field_name("left")?,
            value.child_by_field_name("right"),
        )),
        _ => None,
    }
}

/// The state a declarator binds to one name, when its value is a primitive
/// or absent. An object or array can change without a write to its name.
fn primitive_state(pattern: Node<'_>, value: Node<'_>, source: &[u8]) -> Option<Named> {
    let primitive = first_argument(value).is_none_or(is_primitive);
    (pattern.kind() == "identifier" && primitive).then(|| Named {
        name: node_text(pattern, source).into(),
        span: span_of(pattern),
    })
}

fn is_primitive(value: Node<'_>) -> bool {
    PRIMITIVES.contains(&value.kind())
}

/// The names `scope` binds inside itself: a function its parameters, a block its
/// declarations, a loop or a `catch` its variable. A script's top level is no
/// scope here.
pub(super) fn names_bound_in<'s>(scope: Node<'_>, source: &'s [u8]) -> Vec<&'s str> {
    names_in(binding_parts(scope), source)
}

/// The patterns through which `scope` binds names inside itself.
fn binding_parts(scope: Node<'_>) -> Vec<Node<'_>> {
    match scope.kind() {
        "statement_block" => code_children(scope)
            .filter(|child| DECLARATIONS.contains(&child.kind()))
            .flat_map(declarator_names)
            .collect(),
        "for_statement" => scope
            .child_by_field_name("initializer")
            .into_iter()
            .flat_map(declarator_names)
            .collect(),
        // `for (x of xs)` without a keyword assigns an outer `x`.
        "for_in_statement" => scope
            .child_by_field_name("kind")
            .and_then(|_| scope.child_by_field_name("left"))
            .into_iter()
            .collect(),
        "catch_clause" => scope.child_by_field_name("parameter").into_iter().collect(),
        _ => parameter_parts(scope),
    }
}

/// A function's parameter list, or its one bare parameter.
fn parameter_parts(scope: Node<'_>) -> Vec<Node<'_>> {
    match is_function(scope) {
        true => ["parameters", "parameter"]
            .iter()
            .filter_map(|field| scope.child_by_field_name(field))
            .collect(),
        false => Vec::new(),
    }
}

/// The name patterns of a declaration's declarators.
fn declarator_names(declaration: Node<'_>) -> Vec<Node<'_>> {
    code_children(declaration)
        .filter(|child| child.kind() == "variable_declarator")
        .filter_map(|declarator| declarator.child_by_field_name("name"))
        .collect()
}

/// Every name the patterns bind, as text.
fn names_in<'s>(patterns: Vec<Node<'_>>, source: &'s [u8]) -> Vec<&'s str> {
    pattern_names(patterns)
        .into_iter()
        .map(|name| node_text(name, source))
        .collect()
}

/// The names the patterns bind, in no order. Only binding positions are entered,
/// so a default value, which reads names and binds none, adds nothing.
///
/// The positions still to enter are held in a list, because a pattern may nest
/// deeper than a thread's stack.
fn pattern_names(patterns: Vec<Node<'_>>) -> Vec<Node<'_>> {
    let mut names = Vec::new();
    let mut waiting = patterns;
    while let Some(pattern) = waiting.pop() {
        let field = match pattern.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                names.push(pattern);
                continue;
            }
            "assignment_pattern" | "object_assignment_pattern" => "left",
            "pair_pattern" => "value",
            "required_parameter" | "optional_parameter" => "pattern",
            "array_pattern" | "object_pattern" | "rest_pattern" | "formal_parameters" => {
                waiting.extend(code_children(pattern));
                continue;
            }
            _ => continue,
        };
        waiting.extend(pattern.child_by_field_name(field));
    }
    names
}
