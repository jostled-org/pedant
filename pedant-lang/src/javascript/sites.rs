//! Call sites, constructors, and member reads, read from the tree.
//!
//! A name counts only where the tree says it is called, constructed, or read:
//! `fetch` in a comment, in a string, or as the tail of `prefetch` is not a
//! call of `fetch`.

use pedant_syntax::tree_sitter::{Node, node_text};
use pedant_types::{Capability, FindingOrigin};

use super::tree_tier::first_argument;
use crate::sink::Sink;

/// Objects whose members are the global scope's own names: `window.fetch` is
/// `fetch`.
const GLOBAL_OBJECTS: &[&str] = &["globalThis", "window", "self"];

/// The longest object, in bytes, that is read when it is not a plain name. The
/// tables name nothing longer than a dotted pair such as `import.meta`.
const OBJECT_LIMIT: usize = 64;

/// A call of a global function, by name.
const GLOBAL_CALLS: &[(&str, Capability, &str)] = &[
    ("fetch", Capability::Network, "fetch"),
    ("eval", Capability::DynamicCode, "eval"),
    ("Function", Capability::DynamicCode, "Function"),
];

/// A timer that compiles its first argument when that argument is a string.
const STRING_TIMERS: &[(&str, &str)] = &[
    ("setTimeout", "setTimeout(string)"),
    ("setInterval", "setInterval(string)"),
];

/// A call of a member of a named global object: `(object, member)`.
const MEMBER_CALLS: &[(&str, &str, Capability, &str)] = &[
    (
        "navigator",
        "sendBeacon",
        Capability::Network,
        "navigator.sendBeacon",
    ),
    ("Date", "now", Capability::SystemTime, "Date.now"),
    (
        "performance",
        "now",
        Capability::SystemTime,
        "performance.now",
    ),
    ("Bun", "spawn", Capability::ProcessExec, "Bun.spawn"),
    ("Bun", "spawnSync", Capability::ProcessExec, "Bun.spawn"),
    ("Bun", "file", Capability::FileRead, "Bun.file"),
    ("Bun", "write", Capability::FileWrite, "Bun.write"),
    ("Deno", "run", Capability::ProcessExec, "Deno.run"),
    ("Deno", "readFile", Capability::FileRead, "Deno.readFile"),
    (
        "Deno",
        "readTextFile",
        Capability::FileRead,
        "Deno.readTextFile",
    ),
    ("Deno", "open", Capability::FileRead, "Deno.open"),
    ("Deno", "readDir", Capability::FileRead, "Deno.readDir"),
    ("Deno", "writeFile", Capability::FileWrite, "Deno.writeFile"),
    (
        "Deno",
        "writeTextFile",
        Capability::FileWrite,
        "Deno.writeTextFile",
    ),
    ("Deno", "remove", Capability::FileWrite, "Deno.remove"),
    ("Deno", "mkdir", Capability::FileWrite, "Deno.mkdir"),
    ("Deno", "rename", Capability::FileWrite, "Deno.rename"),
    ("Deno", "copyFile", Capability::FileWrite, "Deno.copyFile"),
];

/// A constructor of a global, by name.
const GLOBAL_CONSTRUCTORS: &[(&str, Capability, &str)] = &[
    ("WebSocket", Capability::Network, "WebSocket"),
    ("EventSource", Capability::Network, "EventSource"),
    ("XMLHttpRequest", Capability::Network, "XMLHttpRequest"),
    ("Function", Capability::DynamicCode, "Function"),
];

/// A constructor reached through a named global object: `(object, member)`.
const MEMBER_CONSTRUCTORS: &[(&str, &str, Capability, &str)] =
    &[("Deno", "Command", Capability::ProcessExec, "Deno.Command")];

/// A member read of a named object, `(object, member)`. The object of
/// `import.meta.env` is the meta property `import.meta`.
const MEMBER_READS: &[(&str, &str, Capability, &str)] = &[
    ("process", "env", Capability::EnvAccess, "process.env"),
    ("Deno", "env", Capability::EnvAccess, "Deno.env"),
    ("Bun", "env", Capability::EnvAccess, "Bun.env"),
    (
        "import.meta",
        "env",
        Capability::EnvAccess,
        "import.meta.env",
    ),
];

/// A call: of a global by name, or of a member of a named global object.
pub(super) fn call(
    node: Node<'_>,
    callee: Node<'_>,
    arguments: Option<Node<'_>>,
    source: &[u8],
    sink: &mut Sink<'_>,
) {
    match global_name(callee, source) {
        Some(name) => global_call(node, name, arguments, sink),
        None => member_row(node, callee, source, MEMBER_CALLS, sink),
    }
}

/// A `new` expression: of a global by name, or of a member of a named global.
pub(super) fn constructor(node: Node<'_>, source: &[u8], sink: &mut Sink<'_>) {
    let Some(constructed) = node.child_by_field_name("constructor") else {
        return;
    };
    let Some(name) = global_name(constructed, source) else {
        return member_row(node, constructed, source, MEMBER_CONSTRUCTORS, sink);
    };
    if let Some(&(_, capability, evidence)) = GLOBAL_CONSTRUCTORS.iter().find(|row| row.0 == name) {
        sink.at(node, capability, evidence, FindingOrigin::CodeSite);
    }
    let arguments = node.child_by_field_name("arguments");
    if name == "Date" && arguments.and_then(first_argument).is_none() {
        sink.at(
            node,
            Capability::SystemTime,
            "new Date()",
            FindingOrigin::CodeSite,
        );
    }
}

/// A member read of a named object: `process.env`, `import.meta.env`.
pub(super) fn member_read(node: Node<'_>, source: &[u8], sink: &mut Sink<'_>) {
    member_row(node, node, source, MEMBER_READS, sink);
}

/// The global a callee names: a bare identifier, or a member of
/// `globalThis`, `window`, or `self`.
fn global_name<'s>(callee: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    match callee.kind() {
        "identifier" => Some(node_text(callee, source)),
        "member_expression" => member_parts(callee, source)
            .filter(|(object, _)| GLOBAL_OBJECTS.contains(object))
            .map(|(_, member)| member),
        _ => None,
    }
}

/// A call of a global function, and a timer that compiles a string.
fn global_call(node: Node<'_>, name: &str, arguments: Option<Node<'_>>, sink: &mut Sink<'_>) {
    if let Some(&(_, capability, evidence)) = GLOBAL_CALLS.iter().find(|row| row.0 == name) {
        sink.at(node, capability, evidence, FindingOrigin::CodeSite);
    }
    let Some(&(_, evidence)) = STRING_TIMERS.iter().find(|row| row.0 == name) else {
        return;
    };
    let compiles = arguments
        .and_then(first_argument)
        .is_some_and(|first| matches!(first.kind(), "string" | "template_string"));
    if compiles {
        sink.at(
            node,
            Capability::DynamicCode,
            evidence,
            FindingOrigin::CodeSite,
        );
    }
}

/// The row of `table` that `member` matches, recorded at `node`.
fn member_row(
    node: Node<'_>,
    member: Node<'_>,
    source: &[u8],
    table: &[(&str, &str, Capability, &str)],
    sink: &mut Sink<'_>,
) {
    let Some((object, property)) = member_parts(member, source) else {
        return;
    };
    let row = table
        .iter()
        .find(|row| row.0 == object && row.1 == property);
    if let Some(&(_, _, capability, evidence)) = row {
        sink.at(node, capability, evidence, FindingOrigin::CodeSite);
    }
}

/// The object text and member name of a `member_expression`.
pub(super) fn member_parts<'s>(node: Node<'_>, source: &'s [u8]) -> Option<(&'s str, &'s str)> {
    if node.kind() != "member_expression" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    Some((object_text(object, source), node_text(property, source)))
}

/// The text of a member's object where a name could match it, and `""` for
/// any longer expression.
///
/// The object of each link in `a.b().c()` holds every link before it, so
/// reading them all whole costs a chain its length squared.
pub(super) fn object_text<'s>(object: Node<'_>, source: &'s [u8]) -> &'s str {
    match object.kind() == "identifier" || object.byte_range().len() <= OBJECT_LIMIT {
        true => node_text(object, source),
        false => "",
    }
}
