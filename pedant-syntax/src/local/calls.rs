//! Callee syntax. An unknown receiver is never discarded to match a bare name.
use super::{
    Call,
    collect::{Context, ancestors, children},
};
use crate::{SyntaxLanguage, tree_sitter::Node};
use pedant_types::ResolutionGap;

pub(super) fn invocation(ctx: &Context<'_>, node: Node<'_>) -> Option<Call> {
    let mut component = false;
    let callee = match node.kind() {
        "call" | "invocation_expression" => node.child_by_field_name("function")?,
        "call_expression" => node
            .child_by_field_name("function")
            .or_else(|| node.named_child(0))?,
        "new_expression" => node.child_by_field_name("constructor")?,
        "object_creation_expression" => node.child_by_field_name("type")?,
        "method_invocation" => return java(ctx, node),
        "command" => node.child_by_field_name("name")?,
        "jsx_opening_element" | "jsx_self_closing_element" => {
            component = true;
            node.child_by_field_name("name")?
        }
        _ => return None,
    };
    let text = ctx.text(callee);
    match (ctx.language, text) {
        (SyntaxLanguage::Bash, "source" | ".") => None,
        (SyntaxLanguage::Hip, "hipLaunchKernelGGL") => Some(launch(ctx, node, callee)),
        (
            SyntaxLanguage::JavaScript | SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx,
            "require",
        ) if node
            .parent()
            .is_some_and(|p| p.kind() == "variable_declarator") =>
        {
            None
        }
        _ if component && text.starts_with(char::is_lowercase) => None,
        _ => Some(ordinary(ctx, callee, component)),
    }
}
fn ordinary(ctx: &Context<'_>, callee: Node<'_>, component: bool) -> Call {
    let text = ctx.text(callee);
    let uncertainty = match callee.kind() {
        "template_function" | "template_method" => Some(ResolutionGap::UnsupportedSyntax),
        "subscript"
        | "subscript_expression"
        | "element_access_expression"
        | "call"
        | "call_expression"
        | "parenthesized_expression" => Some(ResolutionGap::DynamicDispatch),
        _ if text.contains(['$', '[', '(']) || text == "eval" => {
            Some(ResolutionGap::DynamicDispatch)
        }
        _ if ancestors(callee).any(|n| n.kind().starts_with("preproc_if")) => {
            Some(ResolutionGap::ConditionalCompilation)
        }
        _ => None,
    };
    Call {
        site: ctx.site(callee),
        callee: text.into(),
        uncertainty,
        component,
    }
}
fn java(ctx: &Context<'_>, node: Node<'_>) -> Option<Call> {
    let name = node.child_by_field_name("name")?;
    let start = node.child_by_field_name("object").unwrap_or(name);
    let mut call = ordinary(ctx, start, false);
    let range = start.start_byte()..name.end_byte();
    call.callee = ctx.source.get(range.clone())?.into();
    let end = ctx.site(name);
    call.site.span =
        pedant_types::StructureSpan::new(range, call.site.span.start_line(), end.span.end_line());
    call.site.end = end.end;
    Some(call)
}
fn launch(ctx: &Context<'_>, node: Node<'_>, callee: Node<'_>) -> Call {
    let kernel = node
        .child_by_field_name("arguments")
        .and_then(|args| children(args).find(|child| child.kind() != "comment"))
        .filter(|name| {
            matches!(
                name.kind(),
                "identifier" | "qualified_identifier" | "template_function"
            )
        });
    let mut call = ordinary(ctx, kernel.unwrap_or(callee), false);
    call.uncertainty = Some(ResolutionGap::MacroExpansion);
    call
}
