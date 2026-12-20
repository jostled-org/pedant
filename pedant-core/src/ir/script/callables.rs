//! Functions and classes: their names, parameters, bodies, and methods.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{code_children, lines_of, sole_child, span_of, unparenthesized};

use super::facts::{ScriptClass, ScriptFunction};
use super::syntax::{is_function, member_parts, plain_name};

/// The declarations without a body that still state a parameter list.
const SIGNATURE_KINDS: &[&str] = &[
    "function_signature",
    "method_signature",
    "abstract_method_signature",
];

/// The node kinds that are a class.
const CLASS_KINDS: &[&str] = &["class_declaration", "abstract_class_declaration", "class"];

/// The name a callable or class has when nothing names it.
const ANONYMOUS: &str = "<anonymous>";

/// The longest text that names a callable or a class, in bytes. An assignment
/// target may hold whole functions, each assigned to a target of its own.
const LONGEST_NAME: usize = 256;

/// The function fact `node`, held by `holder`, states, if it is a function or a
/// signature.
pub(super) fn function(
    node: Node<'_>,
    holder: Option<Node<'_>>,
    source: &[u8],
) -> Option<ScriptFunction> {
    if !is_function(node) && !SIGNATURE_KINDS.contains(&node.kind()) {
        return None;
    }
    let body_line_count = node.child_by_field_name("body").map_or(0, lines_of);
    Some(ScriptFunction {
        name: name_of(node, holder, source),
        span: span_of(node),
        param_count: param_count(node, source),
        states_result: node.child_by_field_name("return_type").is_some(),
        body_line_count,
    })
}

/// The class fact `node`, held by `holder`, states, if it is a class.
pub(super) fn class(
    node: Node<'_>,
    holder: Option<Node<'_>>,
    source: &[u8],
) -> Option<ScriptClass> {
    // The `class` keyword is an unnamed node of the same kind as a class
    // expression, so only a named node is a class.
    if !node.is_named() || !CLASS_KINDS.contains(&node.kind()) {
        return None;
    }
    let methods: Vec<Node<'_>> = node
        .child_by_field_name("body")
        .into_iter()
        .flat_map(code_children)
        .filter(|member| member.kind() == "method_definition")
        .collect();
    Some(ScriptClass {
        name: name_of(node, holder, source),
        span: span_of(node),
        method_count: methods.len(),
        forwarder_count: methods
            .iter()
            .filter(|method| is_forwarder(**method, source))
            .count(),
    })
}

/// Its own name, else the name `holder` binds it to, else `<anonymous>`.
fn name_of(node: Node<'_>, holder: Option<Node<'_>>, source: &[u8]) -> Box<str> {
    let bound = || {
        let parent = holder?;
        let field = match parent.kind() {
            "variable_declarator" | "public_field_definition" | "field_definition" => "name",
            "pair" => "key",
            "assignment_expression" => "left",
            _ => return None,
        };
        parent.child_by_field_name(field)
    };
    node.child_by_field_name("name")
        .or_else(bound)
        .filter(|name| name.byte_range().len() <= LONGEST_NAME)
        .map_or(Box::from(ANONYMOUS), |name| {
            Box::from(node_text(name, source))
        })
}

/// Its parameters, without a TypeScript `this` parameter. An arrow function's
/// lone unparenthesized parameter is one.
fn param_count(node: Node<'_>, source: &[u8]) -> usize {
    if node.child_by_field_name("parameter").is_some() {
        return 1;
    }
    node.child_by_field_name("parameters")
        .map_or(0, |parameters| {
            code_children(parameters)
                .filter(|parameter| !is_this_parameter(*parameter, source))
                .count()
        })
}

/// Whether a parameter is TypeScript's `this: T`, which types the receiver and
/// is no argument.
fn is_this_parameter(parameter: Node<'_>, source: &[u8]) -> bool {
    parameter
        .child_by_field_name("pattern")
        .is_some_and(|pattern| plain_name(pattern, source) == Some("this"))
}

/// Whether a method's body is one call of a member of one of its own fields,
/// `this.<field>.<method>(…)`, returned or not, awaited or not.
fn is_forwarder(method: Node<'_>, source: &[u8]) -> bool {
    let Some(statement) = method.child_by_field_name("body").and_then(sole_child) else {
        return false;
    };
    let returned = match statement.kind() {
        "return_statement" | "expression_statement" => code_children(statement).next(),
        _ => None,
    };
    let Some(mut call) = returned.map(unparenthesized) else {
        return false;
    };
    if call.kind() == "await_expression" {
        let Some(awaited) = code_children(call).next() else {
            return false;
        };
        call = unparenthesized(awaited);
    }
    call.kind() == "call_expression"
        && call
            .child_by_field_name("function")
            .and_then(|callee| callee.child_by_field_name("object"))
            .and_then(|receiver| member_parts(receiver, source))
            .is_some_and(|(object, _)| object == Some("this"))
}
