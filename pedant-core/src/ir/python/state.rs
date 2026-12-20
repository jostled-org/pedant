//! Module-level names that functions change.
//!
//! Each function remembers the names it binds and the names it changes. When
//! it closes, a change to a name it does not bind passes out to the function
//! around it, so no change costs the depth it stands at.

use std::collections::{BTreeMap, BTreeSet};

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::IrSpan;
use crate::ir::tree::{code_children, span_of};

use super::syntax::{bound_names, parameter_name};

/// The methods that change a list, a dict, a set, or a deque.
const MUTATORS: &[&str] = &[
    "add",
    "append",
    "appendleft",
    "clear",
    "difference_update",
    "discard",
    "extend",
    "extendleft",
    "insert",
    "intersection_update",
    "move_to_end",
    "pop",
    "popitem",
    "popleft",
    "remove",
    "reverse",
    "rotate",
    "setdefault",
    "sort",
    "subtract",
    "symmetric_difference_update",
    "update",
];

/// The calls that build a container.
const CONTAINERS: &[&str] = &[
    "Counter",
    "OrderedDict",
    "collections.Counter",
    "collections.OrderedDict",
    "collections.defaultdict",
    "collections.deque",
    "defaultdict",
    "deque",
    "dict",
    "list",
    "set",
];

/// What one function binds and changes.
#[derive(Default)]
struct Frame<'s> {
    bound: BTreeSet<&'s str>,
    /// Each name a `global` statement names, at its first.
    globals: BTreeMap<&'s str, IrSpan>,
    /// The names it gives a new value.
    assigned: BTreeSet<&'s str>,
    changed: Vec<&'s str>,
}

/// The module's names, and what its functions do to them.
pub(super) struct ModuleState<'s> {
    source: &'s [u8],
    frames: Vec<Frame<'s>>,
    /// Each name that module code binds, at its first binding.
    bindings: BTreeMap<&'s str, IrSpan>,
    /// Each name that module code binds to a container, at its first such
    /// binding.
    containers: BTreeMap<&'s str, IrSpan>,
    /// The names that a function changes, with no function between that binds
    /// them.
    changed: BTreeSet<&'s str>,
    /// Each name that a function rebinds with `global`, at its `global`.
    rebound: BTreeMap<&'s str, IrSpan>,
}

impl<'s> ModuleState<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            frames: Vec::new(),
            bindings: BTreeMap::new(),
            containers: BTreeMap::new(),
            changed: BTreeSet::new(),
            rebound: BTreeMap::new(),
        }
    }

    pub(super) fn open_function(&mut self, parameters: Option<Node<'_>>) {
        let mut frame = Frame::default();
        let names = parameters.into_iter().flat_map(code_children);
        frame.bound.extend(names.filter_map(|parameter| {
            parameter_name(parameter).map(|name| node_text(name, self.source))
        }));
        self.frames.push(frame);
    }

    /// Close the innermost function, and pass on what it changed and does not
    /// bind.
    pub(super) fn close_function(&mut self) {
        let Some(closed) = self.frames.pop() else {
            return;
        };
        for (name, at) in &closed.globals {
            if closed.assigned.contains(name) {
                self.rebound.entry(name).or_insert(*at);
            }
        }
        let passed = closed
            .changed
            .into_iter()
            .filter(|name| closed.globals.contains_key(name) || !closed.bound.contains(name));
        match self.frames.last_mut() {
            Some(outer) => outer.changed.extend(passed),
            None => self.changed.extend(passed),
        }
    }

    /// Take in a statement that module code or a function runs. `at_module`
    /// says which.
    pub(super) fn visit(&mut self, node: Node<'_>, at_module: bool) {
        match node.kind() {
            "assignment" | "augmented_assignment" => self.assignment(node, at_module),
            "for_statement" | "for_in_clause" => self.bind_all(node.child_by_field_name("left")),
            "as_pattern_target" | "named_expression" => self.bind_all(Some(node)),
            "global_statement" => self.globals(node),
            "delete_statement" => code_children(node).for_each(|target| self.change(target)),
            "call" => self.call(node),
            _ => {}
        }
    }

    fn assignment(&mut self, node: Node<'_>, at_module: bool) {
        let Some(target) = node.child_by_field_name("left") else {
            return;
        };
        self.change(target);
        let names = bound_names(target);
        if at_module {
            self.bind_module(node, &names);
        }
        if let Some(frame) = self.frames.last_mut() {
            let texts = names.iter().map(|name| node_text(*name, self.source));
            for text in texts {
                frame.bound.insert(text);
                frame.assigned.insert(text);
            }
        }
    }

    /// Take in the names a module-level assignment binds, and whether it binds
    /// them to a new container.
    fn bind_module(&mut self, node: Node<'_>, names: &[Node<'_>]) {
        let built = node.kind() == "assignment"
            && node
                .child_by_field_name("right")
                .is_some_and(|value| self.builds_container(value));
        for name in names {
            let text = node_text(*name, self.source);
            self.bindings.entry(text).or_insert(span_of(node));
            if built {
                self.containers.entry(text).or_insert(span_of(node));
            }
        }
    }

    fn bind_all(&mut self, target: Option<Node<'_>>) {
        let target = match target.map(|target| (target.kind(), target)) {
            Some(("named_expression", walrus)) => walrus.child_by_field_name("name"),
            _ => target,
        };
        let Some(frame) = self.frames.last_mut() else {
            return;
        };
        for name in target.into_iter().flat_map(bound_names) {
            let text = node_text(name, self.source);
            frame.bound.insert(text);
            frame.assigned.insert(text);
        }
    }

    /// Take in a name that a `def`, a `class`, or an import binds in the
    /// innermost function.
    pub(super) fn bind(&mut self, name: &'s str) {
        if let Some(frame) = self.frames.last_mut() {
            frame.bound.insert(name);
        }
    }

    fn globals(&mut self, statement: Node<'_>) {
        let at = span_of(statement);
        let Some(frame) = self.frames.last_mut() else {
            return;
        };
        for name in code_children(statement) {
            frame
                .globals
                .entry(node_text(name, self.source))
                .or_insert(at);
        }
    }

    /// Take in `target[…]`, which changes `target`.
    fn change(&mut self, target: Node<'_>) {
        let changed = (target.kind() == "subscript")
            .then(|| target.child_by_field_name("value"))
            .flatten()
            .filter(|value| value.kind() == "identifier");
        if let (Some(name), Some(frame)) = (changed, self.frames.last_mut()) {
            frame.changed.push(node_text(name, self.source));
        }
    }

    /// Take in `name.method(…)`, which changes `name` when `method` is one that
    /// changes a container.
    fn call(&mut self, call: Node<'_>) {
        let callee = call
            .child_by_field_name("function")
            .filter(|callee| callee.kind() == "attribute");
        let changed = callee.and_then(|callee| {
            let method = node_text(callee.child_by_field_name("attribute")?, self.source);
            let object = callee
                .child_by_field_name("object")
                .filter(|object| object.kind() == "identifier")?;
            MUTATORS.contains(&method).then_some(object)
        });
        if let (Some(name), Some(frame)) = (changed, self.frames.last_mut()) {
            frame.changed.push(node_text(name, self.source));
        }
    }

    fn builds_container(&self, value: Node<'_>) -> bool {
        match value.kind() {
            "list"
            | "dictionary"
            | "set"
            | "list_comprehension"
            | "dictionary_comprehension"
            | "set_comprehension" => true,
            "call" => value
                .child_by_field_name("function")
                .is_some_and(|callee| CONTAINERS.contains(&node_text(callee, self.source))),
            _ => false,
        }
    }

    /// Each name that a function changes or rebinds, once, at its module-level
    /// binding, or at its `global` when module code binds it nowhere.
    pub(super) fn into_sites(self) -> impl Iterator<Item = (IrSpan, &'s str)> {
        let changed = self
            .changed
            .into_iter()
            .filter_map(|name| Some((name, *self.containers.get(name)?)));
        let rebound = self
            .rebound
            .into_iter()
            .map(|(name, at)| (name, self.bindings.get(name).copied().unwrap_or(at)));
        let unique: BTreeMap<&'s str, IrSpan> = changed.chain(rebound).collect();
        unique.into_iter().map(|(name, at)| (at, name))
    }
}
