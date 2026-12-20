//! What a dotted name in a Python file stands for, through its imports.

use std::collections::{BTreeMap, BTreeSet};

use pedant_syntax::tree_sitter::{Node, node_text};

/// The names a file's imports bind, and the names its module code binds.
#[derive(Default)]
pub(super) struct Imports<'s> {
    /// The dotted path that each bound name stands for.
    bound: BTreeMap<&'s str, String>,
    /// The names that a `def`, a `class`, or an assignment at module level
    /// binds.
    defined: BTreeSet<&'s str>,
}

impl<'s> Imports<'s> {
    /// Take in an `import` or a `from … import` statement.
    pub(super) fn add(&mut self, statement: Node<'_>, source: &'s [u8]) {
        let module = statement
            .child_by_field_name("module_name")
            .map(|module| node_text(module, source));
        let mut cursor = statement.walk();
        let names: Vec<Node<'_>> = statement
            .children_by_field_name("name", &mut cursor)
            .collect();
        for name in names {
            let (path, alias) = match name.kind() {
                "aliased_import" => (
                    name.child_by_field_name("name"),
                    name.child_by_field_name("alias"),
                ),
                _ => (Some(name), None),
            };
            let Some(path) = path.map(|path| node_text(path, source)) else {
                continue;
            };
            let (local, stands_for) = match (module, alias) {
                (Some(module), alias) => (
                    alias.map_or(path, |alias| node_text(alias, source)),
                    format!("{module}.{path}"),
                ),
                (None, Some(alias)) => (node_text(alias, source), String::from(path)),
                // `import a.b` binds `a`, which stands for itself.
                (None, None) => {
                    let head = path.split('.').next().unwrap_or(path);
                    (head, String::from(head))
                }
            };
            self.bound.insert(local, stands_for);
        }
    }

    /// Take in a name that module code binds.
    pub(super) fn define(&mut self, name: &'s str) {
        self.defined.insert(name);
    }

    /// The full dotted path `dotted` stands for, if its first name is one the
    /// file imports. A bare name the file neither imports nor defines stands
    /// for a builtin, and keeps its spelling. An attribute of a name the file
    /// does not import stands for nothing this file can say.
    pub(super) fn resolve(&self, dotted: &str) -> Option<String> {
        let (head, rest) = dotted.split_once('.').unwrap_or((dotted, ""));
        match (self.bound.get(head), rest.is_empty()) {
            (Some(path), true) => Some(path.clone()),
            (Some(path), false) => Some(format!("{path}.{rest}")),
            (None, true) if !self.defined.contains(head) => Some(String::from(dotted)),
            (None, _) => None,
        }
    }
}
