//! Writes through Node's `fs`: which names a file binds to the module, and
//! which calls through those names write.
//!
//! A binding is a name, not a scope: a local that shadows an `fs` binding is
//! read as the binding. The calls resolve after the walk, because a function
//! may call through a binding declared below it.

use std::collections::BTreeMap;

use pedant_syntax::tree_sitter::{Node, node_text};
use pedant_types::{Capability, FindingOrigin};

use super::patterns::module_pattern;
use super::sites::{member_parts, object_text};
use super::tree_tier::{first_argument, literal};
use crate::sink::Sink;

/// Functions of Node's `fs` that create, change, or remove a file or
/// directory. `fs/promises` and `fs.promises` name the same functions.
const FS_WRITE_FUNCTIONS: &[&str] = &[
    "appendFile",
    "appendFileSync",
    "chmod",
    "chmodSync",
    "chown",
    "chownSync",
    "copyFile",
    "copyFileSync",
    "cp",
    "cpSync",
    "createWriteStream",
    "link",
    "linkSync",
    "mkdir",
    "mkdirSync",
    "mkdtemp",
    "mkdtempSync",
    "rename",
    "renameSync",
    "rm",
    "rmSync",
    "rmdir",
    "rmdirSync",
    "symlink",
    "symlinkSync",
    "truncate",
    "truncateSync",
    "unlink",
    "unlinkSync",
    "utimes",
    "utimesSync",
    "writeFile",
    "writeFileSync",
];

/// Functions `fs-extra` adds to Node's that write.
const FS_EXTRA_WRITE_FUNCTIONS: &[&str] = &[
    "copy",
    "copySync",
    "emptyDir",
    "emptyDirSync",
    "ensureDir",
    "ensureDirSync",
    "ensureFile",
    "ensureFileSync",
    "mkdirp",
    "mkdirs",
    "move",
    "moveSync",
    "outputFile",
    "outputFileSync",
    "outputJson",
    "outputJsonSync",
    "remove",
    "removeSync",
    "writeJson",
    "writeJsonSync",
];

/// The member of `fs` that is the module again, as promises.
const PROMISES: &str = "promises";

/// The `fs` bindings and member calls of one source.
#[derive(Default)]
pub(super) struct FsWrites<'s> {
    /// Each name bound to a filesystem module, with the module's label. The
    /// first binding of a name keeps it.
    bindings: BTreeMap<&'s str, &'static str>,
    /// Each `name.function(…)` call, with its zero-based position.
    calls: Vec<MemberCall<'s>>,
}

/// A call of a member of a name that may be bound to `fs`.
struct MemberCall<'s> {
    object: &'s str,
    function: &'s str,
    position: (usize, usize),
}

impl<'s> FsWrites<'s> {
    /// An `import` of a filesystem module: bind its default and namespace
    /// names and its `promises`, and report each write function it names.
    pub(super) fn import(
        &mut self,
        node: Node<'_>,
        module: &str,
        source: &'s [u8],
        sink: &mut Sink<'_>,
    ) {
        let Some(label) = fs_module(module) else {
            return;
        };
        let mut cursor = node.walk();
        let clauses = node
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "import_clause");
        for clause in clauses {
            self.import_clause(clause, label, source, sink);
        }
    }

    /// `const fs = require('fs')`, or `const { writeFileSync } = require('fs')`.
    pub(super) fn declarator(&mut self, node: Node<'_>, source: &'s [u8], sink: &mut Sink<'_>) {
        let Some(label) = required_fs_module(node, source) else {
            return;
        };
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        match name.kind() {
            "identifier" => self.bind(node_text(name, source), label),
            "object_pattern" => self.object_pattern(name, label, source, sink),
            _ => {}
        }
    }

    /// Remember a `name.function(…)` or `name.promises.function(…)` call.
    pub(super) fn member_call(&mut self, node: Node<'_>, callee: Node<'_>, source: &'s [u8]) {
        let Some((_, function)) = member_parts(callee, source) else {
            return;
        };
        let Some(object) = callee.child_by_field_name("object") else {
            return;
        };
        let object = match member_parts(object, source) {
            Some((inner, PROMISES)) => inner,
            _ => object_text(object, source),
        };
        let start = node.start_position();
        self.calls.push(MemberCall {
            object,
            function,
            position: (start.row, start.column),
        });
    }

    /// Report each remembered call that writes through a binding.
    pub(super) fn resolve(self, sink: &mut Sink<'_>) {
        for call in &self.calls {
            let Some(&label) = self.bindings.get(call.object) else {
                continue;
            };
            if is_fs_write(label, call.function) {
                let evidence = format!("{label}.{}", call.function);
                sink.at_position(
                    call.position,
                    Capability::FileWrite,
                    &evidence,
                    FindingOrigin::CodeSite,
                );
            }
        }
    }

    /// Bind `name` to a filesystem module, unless an earlier binding holds it.
    ///
    /// A recovered tree can state a binding with no name, which binds nothing.
    fn bind(&mut self, name: &'s str, label: &'static str) {
        if !name.is_empty() {
            self.bindings.entry(name).or_insert(label);
        }
    }

    /// The names one `import_clause` binds.
    fn import_clause(
        &mut self,
        clause: Node<'_>,
        label: &'static str,
        source: &'s [u8],
        sink: &mut Sink<'_>,
    ) {
        let mut cursor = clause.walk();
        for part in clause.named_children(&mut cursor) {
            match part.kind() {
                "identifier" => self.bind(node_text(part, source), label),
                "namespace_import" => self.namespace(part, label, source),
                "named_imports" => self.named_imports(part, label, source, sink),
                _ => {}
            }
        }
    }

    /// `* as name`.
    fn namespace(&mut self, part: Node<'_>, label: &'static str, source: &'s [u8]) {
        if let Some(name) = part.named_child(0) {
            self.bind(node_text(name, source), label);
        }
    }

    /// `{ a, b as c }`: each write function is reported where it is imported.
    fn named_imports(
        &mut self,
        part: Node<'_>,
        label: &'static str,
        source: &'s [u8],
        sink: &mut Sink<'_>,
    ) {
        let mut cursor = part.walk();
        for specifier in part.named_children(&mut cursor) {
            let Some(name) = specifier.child_by_field_name("name") else {
                continue;
            };
            let local = specifier.child_by_field_name("alias").unwrap_or(name);
            self.named(
                specifier,
                node_text(name, source),
                node_text(local, source),
                label,
                sink,
            );
        }
    }

    /// `{ a, b: c }` in a destructured `require`.
    fn object_pattern(
        &mut self,
        pattern: Node<'_>,
        label: &'static str,
        source: &'s [u8],
        sink: &mut Sink<'_>,
    ) {
        let mut cursor = pattern.walk();
        for element in pattern.named_children(&mut cursor) {
            let (name, local) = match element.kind() {
                "shorthand_property_identifier_pattern" => (Some(element), Some(element)),
                "pair_pattern" => (
                    element.child_by_field_name("key"),
                    element.child_by_field_name("value"),
                ),
                _ => (None, None),
            };
            if let (Some(name), Some(local)) = (name, local) {
                let local = node_text(local, source);
                self.named(element, node_text(name, source), local, label, sink);
            }
        }
    }

    /// One imported name: `promises` is the module again, and a write
    /// function is a write.
    fn named(
        &mut self,
        node: Node<'_>,
        name: &str,
        local: &'s str,
        label: &'static str,
        sink: &mut Sink<'_>,
    ) {
        if name == PROMISES {
            self.bind(local, label);
            return;
        }
        if is_fs_write(label, name) {
            let evidence = format!("{label}.{name}");
            sink.at(
                node,
                Capability::FileWrite,
                &evidence,
                FindingOrigin::Import,
            );
        }
    }
}

/// The filesystem module a declarator's `require('…')` names, if it names one.
fn required_fs_module(node: Node<'_>, source: &[u8]) -> Option<&'static str> {
    let value = node.child_by_field_name("value")?;
    if value.kind() != "call_expression" {
        return None;
    }
    let callee = value.child_by_field_name("function")?;
    if callee.kind() != "identifier" || node_text(callee, source) != "require" {
        return None;
    }
    let first = value
        .child_by_field_name("arguments")
        .and_then(first_argument)?;
    fs_module(literal(first, source)?)
}

/// The label of the filesystem module a specifier names: `fs` for Node's own,
/// in any spelling, and `fs-extra` for the library that extends it.
fn fs_module(name: &str) -> Option<&'static str> {
    match module_pattern(name) {
        Some(("fs", _)) => Some("fs"),
        Some(("fs-extra", _)) => Some("fs-extra"),
        _ => None,
    }
}

/// Whether `function` of the filesystem module `label` writes.
fn is_fs_write(label: &str, function: &str) -> bool {
    FS_WRITE_FUNCTIONS.contains(&function)
        || (label == "fs-extra" && FS_EXTRA_WRITE_FUNCTIONS.contains(&function))
}
