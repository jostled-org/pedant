//! Functions and methods, and the classes methods belong to.

use std::collections::{BTreeMap, BTreeSet};

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{code_children, lines_of, sole_child, span_of, unparenthesized};

use super::facts::{PythonCallable, PythonClass};
use super::syntax::{is_docstring, last_name, parameter_name, statements};

/// The decorators that change what a `def` is.
#[derive(Debug, Clone, Copy, Default)]
struct Decorated {
    /// `@staticmethod`, which takes no instance.
    is_static: bool,
    /// `@overload`, a signature with no body.
    is_overload: bool,
    /// `@override`, which fills a contract of a base class.
    is_override: bool,
}

/// A class whose body is open, and the names its methods define.
struct OpenClass<'s> {
    depth: usize,
    /// Its place among the classes.
    place: usize,
    /// Whether the first method of each name only forwards.
    methods: BTreeMap<&'s str, bool>,
}

/// Every function, method, and class of one file, found as the walk meets
/// them.
pub(super) struct Callables<'s> {
    source: &'s [u8],
    found: Vec<PythonCallable>,
    classes: Vec<PythonClass>,
    open: Vec<OpenClass<'s>>,
    /// The first byte of each class body.
    bodies: BTreeSet<usize>,
    /// What decorates each decorated `def`, by its first byte.
    decorated: BTreeMap<usize, (Decorated, Option<usize>)>,
}

impl<'s> Callables<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            found: Vec::new(),
            classes: Vec::new(),
            open: Vec::new(),
            bodies: BTreeSet::new(),
            decorated: BTreeMap::new(),
        }
    }

    /// Take in `node` at `depth` under `holder`, and give its number if it is a
    /// callable.
    pub(super) fn visit(
        &mut self,
        node: Node<'_>,
        depth: usize,
        holder: Option<Node<'_>>,
    ) -> Option<usize> {
        self.close(depth);
        match node.kind() {
            "class_definition" => {
                self.open_class(node, depth);
                None
            }
            "decorated_definition" => {
                self.decorate(node, holder);
                None
            }
            "function_definition" => self.function(node, holder),
            _ => None,
        }
    }

    fn close(&mut self, depth: usize) {
        while self.open.last().is_some_and(|open| open.depth >= depth) {
            let Some(closed) = self.open.pop() else {
                return;
            };
            if let Some(class) = self.classes.get_mut(closed.place) {
                class.method_count = closed.methods.len();
                class.forwarder_count = closed.methods.values().filter(|only| **only).count();
            }
        }
    }

    fn open_class(&mut self, node: Node<'_>, depth: usize) {
        let name = node
            .child_by_field_name("name")
            .map_or("", |name| node_text(name, self.source));
        self.bodies.extend(
            node.child_by_field_name("body")
                .map(|body| body.start_byte()),
        );
        self.open.push(OpenClass {
            depth,
            place: self.classes.len(),
            methods: BTreeMap::new(),
        });
        self.classes.push(PythonClass {
            name: Box::from(name),
            span: span_of(node),
            method_count: 0,
            forwarder_count: 0,
        });
    }

    fn decorate(&mut self, node: Node<'_>, holder: Option<Node<'_>>) {
        let Some(definition) = node.child_by_field_name("definition") else {
            return;
        };
        let mut decorated = Decorated::default();
        for decorator in code_children(node).filter(|child| child.kind() == "decorator") {
            let named = code_children(decorator)
                .next()
                .map(|expression| match expression.kind() {
                    "call" => expression
                        .child_by_field_name("function")
                        .unwrap_or(expression),
                    _ => expression,
                });
            match named.map(|named| last_name(named, self.source)) {
                Some("staticmethod") => decorated.is_static = true,
                Some("overload") => decorated.is_overload = true,
                Some("override") => decorated.is_override = true,
                _ => {}
            }
        }
        let holder = holder.map(|holder| holder.start_byte());
        self.decorated
            .insert(definition.start_byte(), (decorated, holder));
    }

    fn function(&mut self, node: Node<'_>, holder: Option<Node<'_>>) -> Option<usize> {
        let (decorated, holder) = self.decorated.remove(&node.start_byte()).unwrap_or((
            Decorated::default(),
            holder.map(|holder| holder.start_byte()),
        ));
        if decorated.is_overload {
            return None;
        }
        let is_method = holder.is_some_and(|holder| self.bodies.contains(&holder))
            && self.open.last().is_some();
        let name = node
            .child_by_field_name("name")
            .map_or("", |name| node_text(name, self.source));
        let parameters: Vec<Node<'_>> = node
            .child_by_field_name("parameters")
            .into_iter()
            .flat_map(code_children)
            .filter(|parameter| !parameter.kind().ends_with("_separator"))
            .collect();
        let takes_instance = is_method && !decorated.is_static;
        if is_method && !decorated.is_override && !is_dunder(name) {
            let receiver = parameters
                .first()
                .filter(|_| takes_instance)
                .and_then(|receiver| parameter_name(*receiver))
                .map(|receiver| node_text(receiver, self.source));
            self.count_method(node, name, receiver);
        }
        self.found.push(PythonCallable {
            name: Box::from(name),
            span: span_of(node),
            param_count: parameters.len() - usize::from(takes_instance && !parameters.is_empty()),
            states_result: node.child_by_field_name("return_type").is_some(),
            body_line_count: node.child_by_field_name("body").map_or(0, body_lines),
        });
        self.found.len().checked_sub(1)
    }

    /// Count a method of the innermost class under `name`, at its first `def`.
    fn count_method(&mut self, method: Node<'_>, name: &'s str, receiver: Option<&str>) {
        let only_forwards = receiver.is_some_and(|receiver| self.forwards(method, receiver));
        if let Some(class) = self.open.last_mut() {
            class.methods.entry(name).or_insert(only_forwards);
        }
    }

    /// Whether the one statement of a method's body is one call on a field of
    /// `receiver`.
    fn forwards(&self, method: Node<'_>, receiver: &str) -> bool {
        let statement = method.child_by_field_name("body").and_then(sole_child);
        let mut given = statement.and_then(sole_child).map(unparenthesized);
        if let Some(awaited) = given.filter(|given| given.kind() == "await") {
            given = sole_child(awaited);
        }
        given
            .filter(|call| call.kind() == "call")
            .and_then(|call| call.child_by_field_name("function"))
            .and_then(|callee| callee.child_by_field_name("object"))
            .and_then(|field| field.child_by_field_name("object"))
            .is_some_and(|owner| node_text(owner, self.source) == receiver)
    }

    /// The callables and the classes, in source order.
    pub(super) fn into_facts(mut self) -> (Box<[PythonCallable]>, Box<[PythonClass]>) {
        self.close(0);
        (
            self.found.into_boxed_slice(),
            self.classes.into_boxed_slice(),
        )
    }
}

fn is_dunder(name: &str) -> bool {
    name.len() > 4 && name.starts_with("__") && name.ends_with("__")
}

/// The lines of a body after its docstring.
fn body_lines(body: Node<'_>) -> usize {
    let mut held = statements(body);
    let first = held.next();
    match first {
        Some(docstring) if is_docstring(docstring) => held.next().map_or(0, |start| {
            body.end_position().row - start.start_position().row + 1
        }),
        _ => lines_of(body),
    }
}
