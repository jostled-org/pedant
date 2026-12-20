//! The sites a declaration states by its modifiers and its type alone.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::code_children;

use super::context::{Context, annotations};
use super::facts::KotlinSiteKind;
use super::syntax::{call_name, child_of_kind, has_modifier, property_name, text_of_kind};

/// Types other than `Mutable…` whose values change in place. Each is also the
/// name of the call that makes one.
const MUTABLE_TYPES: &[&str] = &["ArrayList", "HashMap", "HashSet", "LinkedHashMap"];

/// Calls that make a value that changes in place.
const MUTABLE_FACTORIES: &[&str] = &[
    "mutableListOf",
    "mutableMapOf",
    "mutableSetOf",
    "arrayListOf",
    "hashMapOf",
    "hashSetOf",
    "linkedMapOf",
    "MutableStateFlow",
    "MutableSharedFlow",
    "MutableLiveData",
    "mutableStateOf",
    "mutableStateListOf",
    "mutableStateMapOf",
];

/// The name `node` declares in `holder`, and each kind of site it is, if it is a function
/// or a property.
pub(super) fn sites<'s>(
    node: Node<'_>,
    holder: Node<'_>,
    context: &Context<'_>,
    source: &'s [u8],
) -> Option<(&'s str, impl Iterator<Item = KotlinSiteKind>)> {
    let property = match node.kind() {
        "function_declaration" => None,
        "property_declaration" => Some(child_of_kind(node, "variable_declaration")?),
        // A parameter without `val` or `var` is no property.
        "class_parameter" => Some(child_of_kind(node, "binding_pattern_kind").map(|_| node)?),
        _ => return None,
    };
    let name = match node.kind() {
        "property_declaration" => property_name(node, source)?,
        _ => text_of_kind(node, "simple_identifier", source)?,
    };
    let is_settled_elsewhere = ["private", "override", "actual"]
        .iter()
        .any(|modifier| has_modifier(node, modifier));
    let is_visible = !context.hidden && !is_settled_elsewhere;
    let declared = stated_type(property.unwrap_or(node));
    let found = [
        (
            KotlinSiteKind::UnannotatedLateinit,
            has_modifier(node, "lateinit")
                && holder.kind() != "statements"
                && annotations(node).next().is_none(),
        ),
        (
            KotlinSiteKind::MutableDataClassProperty,
            context.in_data_class && is_var(node),
        ),
        (
            KotlinSiteKind::ExposedMutableProperty,
            is_visible && property.is_some() && is_mutable(node, declared, source),
        ),
        (
            KotlinSiteKind::TupleDeclaration,
            is_visible && declared.is_some_and(|declared| is_tuple(declared, source)),
        ),
    ];
    let sites = found
        .into_iter()
        .filter_map(|(kind, stands)| stands.then_some(kind));
    Some((name, sites))
}

fn is_var(parameter: Node<'_>) -> bool {
    parameter.kind() == "class_parameter"
        && child_of_kind(parameter, "binding_pattern_kind")
            .is_some_and(|binding| child_of_kind(binding, "var").is_some())
}

/// The named type that `holder` states after its colon, a `?` after it or not.
fn stated_type(holder: Node<'_>) -> Option<Node<'_>> {
    let stated = code_children(holder)
        .find(|child| matches!(child.kind(), "user_type" | "nullable_type"))?;
    match stated.kind() {
        "nullable_type" => child_of_kind(stated, "user_type"),
        _ => Some(stated),
    }
}

/// Whether a property holds a value that changes in place, by its declared
/// type, or by the call that makes it when it declares none.
fn is_mutable(property: Node<'_>, declared: Option<Node<'_>>, source: &[u8]) -> bool {
    match declared {
        Some(declared) => segments(declared, source)
            .last()
            .is_some_and(|name| name.starts_with("Mutable") || MUTABLE_TYPES.contains(&name)),
        None => child_of_kind(property, "call_expression")
            .filter(|_| property.kind() == "property_declaration")
            .and_then(|made| call_name(made, source))
            .is_some_and(|name| MUTABLE_FACTORIES.contains(&name) || MUTABLE_TYPES.contains(&name)),
    }
}

/// Whether a type is `Pair` or `Triple`, spelled with `kotlin.` or without.
fn is_tuple(declared: Node<'_>, source: &[u8]) -> bool {
    let mut segments = segments(declared, source).filter(|segment| *segment != "kotlin");
    matches!(segments.next(), Some("Pair" | "Triple")) && segments.next().is_none()
}

/// The parts of a dotted type name.
pub(super) fn segments<'s>(user_type: Node<'_>, source: &'s [u8]) -> impl Iterator<Item = &'s str> {
    code_children(user_type)
        .filter(|child| child.kind() == "type_identifier")
        .map(move |name| node_text(name, source))
}
