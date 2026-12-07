//! The single sites the script checks judge, one node at a time.

use pedant_syntax::tree_sitter::{Node, node_text};

use super::facts::{ScriptSite, ScriptSiteKind};
use super::syntax::{
    callee_text, code_children, first_argument, is_async_function, is_function, member_parts,
    parent_outside_parentheses, sole_child, span_of, unparenthesized,
};

/// Comment directives that switch the type checker off.
const SUPPRESSIONS: &[&str] = &["@ts-ignore", "@ts-nocheck"];

/// `console` methods that write debugging output. `warn` and `error` are a
/// program's own diagnostics and are not listed.
const CONSOLE_DEBUG: &[&str] = &["log", "debug", "info", "trace", "dir", "table"];

/// The effect runes: each runs its callback after the render.
const EFFECT_RUNES: &[&str] = &["$effect", "$effect.pre"];

/// The assertion node kinds: `x as T` and `<T>x`.
const ASSERTIONS: &[&str] = &["as_expression", "type_assertion"];

/// The site `node` states, if it is one.
pub(super) fn site(node: Node<'_>, source: &[u8]) -> Option<ScriptSite> {
    let (kind, detail) = match node.kind() {
        "predefined_type" => {
            (node_text(node, source) == "any").then_some((ScriptSiteKind::AnyType, None))?
        }
        "as_expression" | "type_assertion" => assertion_of_assertion(node)?,
        "non_null_expression" => (ScriptSiteKind::NonNullAssertion, None),
        "comment" => suppression(node, source)?,
        "catch_clause" => empty_catch(node)?,
        "throw_statement" => throw_without_cause(node, source)?,
        "call_expression" => {
            call_site(node, source).or_else(|| effect_assigns_one_name(node, source))?
        }
        "new_expression" => async_promise_executor(node, source)?,
        "ternary_expression" => ternary_in_ternary(node)?,
        _ => return None,
    };
    let at = match kind {
        ScriptSiteKind::AsyncForEachCallback => first_argument(node)?,
        _ => node,
    };
    Some(ScriptSite {
        kind,
        span: span_of(at),
        detail,
    })
}

/// A site kind and what it names.
type Found = (ScriptSiteKind, Option<Box<str>>);

/// The operand of an assertion: the first code child of `x as T`, the last of
/// `<T>x`.
fn asserted(node: Node<'_>) -> Option<Node<'_>> {
    let operand = match node.kind() {
        "as_expression" => code_children(node).next(),
        _ => code_children(node).last(),
    };
    operand.map(unparenthesized)
}

/// An assertion of an assertion, reported once, at the outermost.
fn assertion_of_assertion(node: Node<'_>) -> Option<Found> {
    let inner = asserted(node)?;
    let outermost =
        parent_outside_parentheses(node).is_none_or(|parent| !ASSERTIONS.contains(&parent.kind()));
    (ASSERTIONS.contains(&inner.kind()) && outermost)
        .then_some((ScriptSiteKind::AssertionOfAssertion, None))
}

/// A comment that opens with a directive that switches the checker off.
///
/// The test is TypeScript's own: after the comment opener and any slashes,
/// stars, and spaces, the text starts with the directive. TypeScript asks for
/// no word boundary after it, so neither does this.
fn suppression(node: Node<'_>, source: &[u8]) -> Option<Found> {
    let text = node_text(node, source);
    let body = text
        .strip_prefix("//")
        .or_else(|| text.strip_prefix("/*"))?
        .trim_start_matches(|c: char| c.is_whitespace() || c == '*' || c == '/');
    let directive = SUPPRESSIONS
        .iter()
        .find(|directive| body.starts_with(**directive))?;
    Some((
        ScriptSiteKind::SuppressionDirective,
        Some(Box::from(*directive)),
    ))
}

/// A `catch` whose body holds no statement, comments or not.
fn empty_catch(node: Node<'_>) -> Option<Found> {
    let body = node.child_by_field_name("body")?;
    code_children(body)
        .next()
        .is_none()
        .then_some((ScriptSiteKind::EmptyCatch, None))
}

/// A `throw new …` in a `catch` that passes on neither the caught error nor a
/// `cause`. A `throw` inside a function the `catch` defines runs later, under
/// no `catch`, so the search for one stops at a function.
fn throw_without_cause(node: Node<'_>, source: &[u8]) -> Option<Found> {
    let thrown = code_children(node).next().map(unparenthesized)?;
    if thrown.kind() != "new_expression" {
        return None;
    }
    let handler = enclosing_catch(node)?;
    let caught = handler
        .child_by_field_name("parameter")
        .filter(|parameter| parameter.kind() == "identifier")
        .map(|parameter| node_text(parameter, source));
    (!passes_cause(thrown, caught, source)).then_some((ScriptSiteKind::ThrowWithoutCause, None))
}

/// The `catch` clause `node` runs in, if no function lies between.
fn enclosing_catch(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if is_function(ancestor) {
            return None;
        }
        if ancestor.kind() == "catch_clause" {
            return Some(ancestor);
        }
        current = ancestor.parent();
    }
    None
}

/// Whether a constructor call passes the caught error as an argument, or an
/// object with a `cause` property.
fn passes_cause(constructed: Node<'_>, caught: Option<&str>, source: &[u8]) -> bool {
    let Some(arguments) = constructed.child_by_field_name("arguments") else {
        return false;
    };
    code_children(arguments)
        .map(unparenthesized)
        .any(|argument| match argument.kind() {
            "identifier" => caught == Some(node_text(argument, source)),
            "object" => code_children(argument).any(|property| names_cause(property, source)),
            _ => false,
        })
}

/// Whether an object property is `cause`, written out or shorthand.
fn names_cause(property: Node<'_>, source: &[u8]) -> bool {
    let key = match property.kind() {
        "pair" => property.child_by_field_name("key"),
        "shorthand_property_identifier" => Some(property),
        _ => None,
    };
    key.is_some_and(|key| node_text(key, source) == "cause")
}

/// A call that hands `forEach` an async function, round-trips through JSON,
/// or writes debugging output.
fn call_site(node: Node<'_>, source: &[u8]) -> Option<Found> {
    let (object, member) = member_parts(node.child_by_field_name("function")?, source)?;
    match (object, member) {
        (_, "forEach") => first_argument(node)
            .filter(|callback| is_async_function(*callback))
            .map(|_| (ScriptSiteKind::AsyncForEachCallback, None)),
        ("JSON", "parse") => first_argument(node)
            .filter(|argument| is_json_stringify(*argument, source))
            .map(|_| (ScriptSiteKind::JsonRoundTrip, None)),
        ("console", method) if CONSOLE_DEBUG.contains(&method) => Some((
            ScriptSiteKind::ConsoleCall,
            Some(Box::from(format!("console.{method}"))),
        )),
        _ => None,
    }
}

/// An effect rune whose callback does nothing but assign one name: a value
/// derived from others, written after the render instead of with it. An
/// augmented assignment accumulates, and is no derivation.
fn effect_assigns_one_name(node: Node<'_>, source: &[u8]) -> Option<Found> {
    if !EFFECT_RUNES.contains(&callee_text(node, source)?) {
        return None;
    }
    let body = first_argument(node)
        .filter(|callback| is_function(*callback))?
        .child_by_field_name("body")?;
    let expression = match body.kind() {
        "statement_block" => sole_child(body)
            .filter(|statement| statement.kind() == "expression_statement")
            .and_then(sole_child)?,
        _ => body,
    };
    let assignment = unparenthesized(expression);
    let target = (assignment.kind() == "assignment_expression")
        .then(|| assignment.child_by_field_name("left"))
        .flatten()
        .filter(|left| left.kind() == "identifier")?;
    Some((
        ScriptSiteKind::EffectAssignsOneName,
        Some(Box::from(node_text(target, source))),
    ))
}

/// Whether `node` is a `JSON.stringify(…)` call.
fn is_json_stringify(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "call_expression"
        && node
            .child_by_field_name("function")
            .and_then(|callee| member_parts(callee, source))
            .is_some_and(|parts| parts == ("JSON", "stringify"))
}

/// `new Promise(async …)`.
fn async_promise_executor(node: Node<'_>, source: &[u8]) -> Option<Found> {
    let constructed = node.child_by_field_name("constructor")?;
    let is_promise = node_text(constructed, source) == "Promise";
    (is_promise && first_argument(node).is_some_and(is_async_function))
        .then_some((ScriptSiteKind::AsyncPromiseExecutor, None))
}

/// A conditional with another as an operand, reported once, at the outermost.
fn ternary_in_ternary(node: Node<'_>) -> Option<Found> {
    let nested = ["condition", "consequence", "alternative"]
        .iter()
        .filter_map(|field| node.child_by_field_name(field))
        .any(|operand| unparenthesized(operand).kind() == "ternary_expression");
    let outermost =
        parent_outside_parentheses(node).is_none_or(|parent| parent.kind() != "ternary_expression");
    (nested && outermost).then_some((ScriptSiteKind::TernaryInTernary, None))
}
