//! `except` clauses, and the exceptions raised in them.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{children, code_children, span_of};

use super::facts::{ExceptClause, PythonSite, PythonSiteKind};
use super::syntax::{is_dotted, is_placeholder};

/// The names that catch every exception.
const EVERYTHING: &[&str] = &[
    "Exception",
    "BaseException",
    "builtins.Exception",
    "builtins.BaseException",
];

/// The site of one `except` clause, which does not yet know whether it raises.
///
/// Since Python 3.14 a clause may name several types with no parentheses, as
/// `except A, B:` does, so every type it names is read.
pub(super) fn clause_site(clause: Node<'_>, source: &[u8]) -> PythonSite {
    let mut cursor = clause.walk();
    let caught: Vec<Node<'_>> = clause
        .children_by_field_name("value", &mut cursor)
        .map(|value| match value.kind() {
            "as_pattern" => code_children(value).next().unwrap_or(value),
            _ => value,
        })
        .collect();
    let body = children(clause).find(|child| child.kind() == "block");
    let detail = match (caught.first(), caught.last()) {
        (Some(first), Some(last)) => source
            .get(first.start_byte()..last.end_byte())
            .map_or("", |text| std::str::from_utf8(text).unwrap_or("")),
        _ => "except",
    };
    PythonSite {
        kind: PythonSiteKind::Except(ExceptClause {
            catches_everything: caught.is_empty()
                || caught
                    .iter()
                    .any(|caught| catches_everything(*caught, source)),
            is_empty: body.is_none_or(|body| code_children(body).all(is_placeholder)),
            raises: false,
        }),
        span: span_of(clause),
        detail: Box::from(detail),
    }
}

fn catches_everything(caught: Node<'_>, source: &[u8]) -> bool {
    match caught.kind() {
        "tuple" | "parenthesized_expression" => {
            code_children(caught).any(|name| names_everything(name, source))
        }
        _ => names_everything(caught, source),
    }
}

/// Whether `name` spells a type that catches every exception. The length is
/// compared first, so a long argument costs nothing to rule out.
fn names_everything(name: Node<'_>, source: &[u8]) -> bool {
    let range = name.byte_range();
    EVERYTHING.iter().any(|everything| {
        everything.len() == range.len() && source.get(range.clone()) == Some(everything.as_bytes())
    })
}

/// Whether the arguments of `call` name a type that catches every exception.
pub(super) fn passes_everything(call: Node<'_>, source: &[u8]) -> bool {
    call.child_by_field_name("arguments")
        .is_some_and(|arguments| {
            code_children(arguments).any(|argument| names_everything(argument, source))
        })
}

/// The site of a `raise` that drops the exception its clause caught, if it is
/// one: a `raise` of a call, with no `from`.
pub(super) fn raise_site(statement: Node<'_>, source: &[u8]) -> Option<PythonSite> {
    if statement.child_by_field_name("cause").is_some() {
        return None;
    }
    let raised = code_children(statement).next()?;
    let callee = (raised.kind() == "call")
        .then(|| raised.child_by_field_name("function"))
        .flatten()
        .filter(|callee| is_dotted(*callee))?;
    let name = node_text(callee, source);
    (name != "SystemExit").then(|| PythonSite {
        kind: PythonSiteKind::RaiseWithoutCause,
        span: span_of(statement),
        detail: Box::from(name),
    })
}
