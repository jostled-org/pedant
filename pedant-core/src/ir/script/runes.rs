//! What a script's runes declare and what it writes, for the checks that judge
//! the two together: a write to a prop declared without `$bindable()`, and
//! primitive `$state` that nothing writes.
//!
//! The walk records; [`judge`] decides once every region of a component, or
//! the whole of a module, is in, because a write in markup answers for a
//! declaration in the script.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::IrSpan;

use super::facts::{ScriptSite, ScriptSiteKind};
use super::syntax::{callee_text, code_children, first_argument, is_function, span_of};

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
    /// Record what `node` declares or writes.
    pub(super) fn visit(&mut self, node: Node<'_>, source: &[u8]) {
        if node.kind() == "variable_declarator" {
            self.declarator(node, source);
        }
        if is_function(node) {
            let parameters = parameter_parts(node);
            self.declared.extend(names_in(&parameters, source));
        }
        if let Some(target) = written_target(node) {
            self.write_targets(target, source);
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
        self.declared.extend(names_in(&[pattern], source));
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

    fn write_targets(&mut self, target: Node<'_>, source: &[u8]) {
        let names = match target.kind() {
            "identifier" => vec![target],
            "array_pattern" | "object_pattern" => pattern_names(target),
            _ => Vec::new(),
        };
        let writes = names.into_iter().map(|name| {
            let text = node_text(name, source);
            Write {
                shadowed: shadowed(name, text, source),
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
    let unbindable = facts
        .writes
        .iter()
        .filter(|write| !write.shadowed && !template.contains(&write.named.name))
        .filter(|write| {
            facts
                .props
                .iter()
                .any(|prop| prop.name == write.named.name && !prop.bindable)
        })
        .map(|write| site(ScriptSiteKind::UnbindablePropWrite, &write.named));
    let unwritten = facts
        .states
        .iter()
        .filter(|state| !bound.contains(&state.name))
        .filter(|state| {
            facts
                .writes
                .iter()
                .all(|write| write.named.name != state.name)
        })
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

/// Whether a declaration between `name` and its script's top level binds
/// `text`: a parameter, a block's declaration, a loop or `catch` variable.
fn shadowed(name: Node<'_>, text: &str, source: &[u8]) -> bool {
    let mut current = name.parent();
    while let Some(scope) = current {
        let parts = binding_parts(scope);
        if names_in(&parts, source)
            .iter()
            .any(|bound| &**bound == text)
        {
            return true;
        }
        current = scope.parent();
    }
    false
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
            .map(declarator_names)
            .unwrap_or_default(),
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
fn names_in(patterns: &[Node<'_>], source: &[u8]) -> Vec<Box<str>> {
    patterns
        .iter()
        .flat_map(|pattern| pattern_names(*pattern))
        .map(|name| Box::from(node_text(name, source)))
        .collect()
}

/// The names a pattern binds. Only binding positions are entered, so a
/// default value, which reads names and binds none, adds nothing.
fn pattern_names(pattern: Node<'_>) -> Vec<Node<'_>> {
    let bound = match pattern.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => return vec![pattern],
        "assignment_pattern" | "object_assignment_pattern" => {
            pattern.child_by_field_name("left").into_iter().collect()
        }
        "pair_pattern" => pattern.child_by_field_name("value").into_iter().collect(),
        "required_parameter" | "optional_parameter" => {
            pattern.child_by_field_name("pattern").into_iter().collect()
        }
        "array_pattern" | "object_pattern" | "rest_pattern" | "formal_parameters" => {
            code_children(pattern).collect()
        }
        _ => Vec::new(),
    };
    bound.into_iter().flat_map(pattern_names).collect()
}
