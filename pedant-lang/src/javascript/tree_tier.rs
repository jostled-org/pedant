//! The tree tier: one walk over a bound session's tree reads module
//! references, call sites, constructors, member reads, and `fs` bindings.

use std::sync::Arc;

use pedant_syntax::tree_sitter::{Node, node_text, walk_descendants};
use pedant_types::{Capability, CapabilityFinding, FindingOrigin, Language};

use super::fs_writes::FsWrites;
use super::patterns::module_pattern;
use super::sites;
use crate::sink::Sink;

/// Every finding the tree under `root` states, in source order.
pub(super) fn read(
    root: Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    language: Language,
) -> Vec<CapabilityFinding> {
    let mut sink = Sink::new(path, language);
    let mut fs_writes = FsWrites::default();
    walk_descendants(root, |node| visit(node, source, &mut sink, &mut fs_writes));
    fs_writes.resolve(&mut sink);
    sink.into_ordered()
}

/// Read one node. The kinds are disjoint, so each node answers one question.
fn visit<'s>(node: Node<'_>, source: &'s [u8], sink: &mut Sink<'_>, fs_writes: &mut FsWrites<'s>) {
    match node.kind() {
        "import_statement" => import_statement(node, source, sink, fs_writes),
        "call_expression" => call_expression(node, source, sink, fs_writes),
        "new_expression" => sites::constructor(node, source, sink),
        "member_expression" => sites::member_read(node, source, sink),
        "variable_declarator" => fs_writes.declarator(node, source, sink),
        _ => {}
    }
}

/// An `import … from 'm'`: the module's capability, and any `fs` binding.
fn import_statement<'s>(
    node: Node<'_>,
    source: &'s [u8],
    sink: &mut Sink<'_>,
    fs_writes: &mut FsWrites<'s>,
) {
    let Some(source_node) = node.child_by_field_name("source") else {
        return;
    };
    let module = literal_text(source_node, source);
    module_reference(node, module, sink);
    fs_writes.import(node, module, source, sink);
}

/// A call: `require(…)` and `import(…)` load a module; any other call is a
/// call site, and a member call may write through an `fs` binding.
fn call_expression<'s>(
    node: Node<'_>,
    source: &'s [u8],
    sink: &mut Sink<'_>,
    fs_writes: &mut FsWrites<'s>,
) {
    let Some(callee) = node.child_by_field_name("function") else {
        return;
    };
    let arguments = node.child_by_field_name("arguments");
    match callee.kind() {
        "import" => module_load(node, arguments, source, sink, "import(expr)"),
        "identifier" if node_text(callee, source) == "require" => {
            module_load(node, arguments, source, sink, "require(expr)")
        }
        _ => {
            sites::call(node, callee, arguments, source, sink);
            fs_writes.member_call(node, callee, source);
        }
    }
}

/// A `require(…)` or `import(…)`: a literal names a module, and anything else
/// loads code chosen at runtime.
fn module_load(
    node: Node<'_>,
    arguments: Option<Node<'_>>,
    source: &[u8],
    sink: &mut Sink<'_>,
    computed: &str,
) {
    let Some(first) = arguments.and_then(first_argument) else {
        return;
    };
    match literal(first, source) {
        Some(module) => module_reference(node, module, sink),
        None => sink.at(
            node,
            Capability::DynamicCode,
            computed,
            FindingOrigin::CodeSite,
        ),
    }
}

/// The capability a module reference names, if the tables know the module.
fn module_reference(node: Node<'_>, module: &str, sink: &mut Sink<'_>) {
    if let Some((pattern, capability)) = module_pattern(module) {
        sink.at(node, capability, pattern, FindingOrigin::Import);
    }
}

/// The first argument of an `arguments` node. A tagged template passes a
/// `template_string` in its place, which has no argument list.
pub(super) fn first_argument(arguments: Node<'_>) -> Option<Node<'_>> {
    if arguments.kind() != "arguments" {
        return None;
    }
    arguments.named_child(0)
}

/// The text of a string, or of a template with no substitution, without its
/// delimiters. Anything else is computed.
pub(super) fn literal<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    let mut cursor = node.walk();
    let substituted = node
        .named_children(&mut cursor)
        .any(|child| child.kind() == "template_substitution");
    match (node.kind(), substituted) {
        ("string", _) | ("template_string", false) => Some(literal_text(node, source)),
        _ => None,
    }
}

/// A string node's text without its quotes or backticks.
fn literal_text<'s>(node: Node<'_>, source: &'s [u8]) -> &'s str {
    let raw = node_text(node, source);
    raw.strip_prefix(['\'', '"', '`'])
        .and_then(|inner| inner.strip_suffix(['\'', '"', '`']))
        .unwrap_or(raw)
}
