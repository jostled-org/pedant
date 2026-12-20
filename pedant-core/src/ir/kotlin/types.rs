//! Classes, objects, and interfaces: their names, methods, and forwarders.

use std::collections::BTreeSet;

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::{children, span_of};

use super::callables::{expression_of, parameter_names};
use super::facts::KotlinType;
use super::syntax::{
    child_of_kind, code_children, has_modifier, member_parts, property_name, sole_child,
    takes_function, text_of_kind, unparenthesized,
};

/// The name Kotlin gives a companion object that states none.
const COMPANION: &str = "Companion";

/// The type fact `node` states, if it is a named class, object, or interface.
pub(super) fn kotlin_type(node: Node<'_>, source: &[u8]) -> Option<KotlinType> {
    let named = text_of_kind(node, "type_identifier", source);
    let name = match node.kind() {
        "class_declaration" | "object_declaration" => named?,
        "companion_object" => named.unwrap_or(COMPANION),
        _ => return None,
    };
    let body =
        children(node).find(|child| matches!(child.kind(), "class_body" | "enum_class_body"));
    let methods: Vec<Node<'_>> = body
        .into_iter()
        .flat_map(code_children)
        .filter(|member| {
            member.kind() == "function_declaration" && !has_modifier(*member, "override")
        })
        .collect();
    let owner = Owner {
        name,
        properties: match methods.is_empty() {
            true => BTreeSet::new(),
            false => own_properties(node, body, source),
        },
    };
    let forwarder_count = methods
        .iter()
        .filter(|method| is_forwarder(**method, &owner, source))
        .count();
    Some(KotlinType {
        name: Box::from(name),
        span: span_of(node),
        method_count: methods.len(),
        forwarder_count,
    })
}

/// The properties a type declares, in its primary constructor and its body.
fn own_properties<'s>(
    node: Node<'_>,
    body: Option<Node<'_>>,
    source: &'s [u8],
) -> BTreeSet<&'s str> {
    let constructed = child_of_kind(node, "primary_constructor")
        .into_iter()
        .flat_map(code_children)
        // A parameter without `val` or `var` is no property.
        .filter(|parameter| child_of_kind(*parameter, "binding_pattern_kind").is_some())
        .filter_map(|parameter| text_of_kind(parameter, "simple_identifier", source));
    let declared = body
        .into_iter()
        .flat_map(code_children)
        .filter(|member| member.kind() == "property_declaration")
        .filter_map(|property| property_name(property, source));
    constructed.chain(declared).collect()
}

/// A type as its methods see it: its name and its own properties.
struct Owner<'s> {
    name: &'s str,
    properties: BTreeSet<&'s str>,
}

/// Whether a method's body is one call of a member of one of its type's own
/// properties, `<property>.<method>(…)` or `this.<property>.<method>(…)`,
/// returned or not.
///
/// A call that takes a lambda is none: the lambda is where Kotlin writes a
/// body, as in `scope.launch { … }`, so the method holds work of its own.
fn is_forwarder(method: Node<'_>, owner: &Owner<'_>, source: &[u8]) -> bool {
    let Some(call) = sole_call(method).filter(|call| !takes_function(*call)) else {
        return false;
    };
    let Some((receiver, _)) = code_children(call)
        .next()
        .and_then(|callee| member_parts(callee, source))
    else {
        return false;
    };
    let receiver = asserted(receiver);
    match member_parts(receiver, source) {
        Some((object, property)) => {
            owner.properties.contains(property) && is_this(object, method, owner, source)
        }
        None => {
            let name = node_text(receiver, source);
            receiver.kind() == "simple_identifier"
                && owner.properties.contains(name)
                && parameter_names(method, source).all(|taken| taken != name)
        }
    }
}

/// Whether `object` names the instance of `owner` inside `method`. A bare
/// `this` in an extension names the extension's receiver.
fn is_this(object: Node<'_>, method: Node<'_>, owner: &Owner<'_>, source: &[u8]) -> bool {
    if object.kind() != "this_expression" {
        return false;
    }
    match text_of_kind(object, "type_identifier", source) {
        Some(label) => label == owner.name,
        None => child_of_kind(method, "receiver_type").is_none(),
    }
}

/// What a receiver is, without the parentheses and the `!!` around it.
fn asserted(receiver: Node<'_>) -> Node<'_> {
    let inner = unparenthesized(receiver);
    match inner.kind() {
        "postfix_expression" if child_of_kind(inner, "!!").is_some() => {
            code_children(inner).next().unwrap_or(inner)
        }
        _ => inner,
    }
}

/// The call that is all of a method's body.
fn sole_call(method: Node<'_>) -> Option<Node<'_>> {
    let body = child_of_kind(method, "function_body")?;
    let statement = match expression_of(body) {
        Some(expression) => expression,
        None => sole_child(sole_child(body)?)?,
    };
    let handed_back = match statement.kind() {
        "jump_expression" => returned(statement)?,
        _ => statement,
    };
    let call = unparenthesized(handed_back);
    (call.kind() == "call_expression").then_some(call)
}

/// What a `return` hands back. Another jump hands back nothing.
fn returned(jump: Node<'_>) -> Option<Node<'_>> {
    jump.child(0)
        .filter(|keyword| matches!(keyword.kind(), "return" | "return@"))?;
    code_children(jump).last()
}
