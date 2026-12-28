//! The walks of the two constructs whose parts sit at different nesting
//! levels: an `if` chain and a `for` loop.
//!
//! An `else if` continues the `if` before it rather than nesting inside it, so
//! every link of a chain is recorded at the level of the leading `if`. A `for`
//! loop evaluates its iterator once, before the first iteration, so the
//! iterator is walked outside the loop and only the pattern and body inside it.

use syn::visit::Visit;
use syn::{Expr, ExprForLoop, ExprIf};

use crate::ir::facts::{BranchContext, ControlFlowKind, ElseInfo};
use crate::ir::type_introspection::for_each_pat_ident;

use super::extractor::IrExtractor;
use super::path_bindings::LexicalScope;
use super::syn_helpers::{count_else_chain, span_from};

/// Walk an `if` and every `else if` link that continues it.
///
/// Each link is recorded at the depth and enclosing branch of the leading
/// `if`. Only the leading `if` carries the chain length, so an else-chain
/// finding fires once per chain, and every link that has an `else` records
/// that `else` token. Each link's condition and body, and the final `else`
/// block, are walked one level deeper, inside an `if` branch.
pub(super) fn visit_if_chain(extractor: &mut IrExtractor, head: &ExprIf) {
    let mut chain_len = Some(count_else_chain(head));
    let mut link = Some(head);
    while let Some(current) = link {
        record_link(extractor, current, chain_len.take());
        link = within_if_branch(extractor, |inner| visit_link_parts(inner, current));
    }
}

/// Walk a `for` loop: its attributes and iterator at the enclosing level, then
/// its label, pattern, and body inside the loop.
pub(super) fn visit_for_loop(extractor: &mut IrExtractor, node: &ExprForLoop) {
    for attr in &node.attrs {
        extractor.visit_attribute(attr);
    }
    extractor.visit_expr(&node.expr);
    let span = span_from(node.for_token.span.start());
    extractor.visit_loop_body(ControlFlowKind::ForLoop, span, |inner| {
        for_each_pat_ident(&node.pat, &mut |name| {
            inner.push_binding_fact(name, None, false, false, false, None);
        });
        inner
            .fn_scope
            .record_refcounted_loop_bindings(&node.pat, &node.expr);
        if let Some(label) = &node.label {
            inner.visit_label(label);
        }
        inner.visit_pat(&node.pat);
        let scope = inner.sites.paths.enter(LexicalScope::Block);
        inner.sites.paths.pattern(&node.pat);
        inner.visit_block(&node.body);
        inner.sites.paths.restore(scope);
    });
}

/// Record one link of a chain at the level the chain occupies.
fn record_link(extractor: &mut IrExtractor, link: &ExprIf, chain_len: Option<usize>) {
    let else_info = link.else_branch.as_ref().map(|(else_token, _)| ElseInfo {
        chain_len,
        span: Some(span_from(else_token.span.start())),
    });
    let span = span_from(link.if_token.span.start());
    let depth = extractor.depth + 1;
    extractor.push_control_flow(ControlFlowKind::If, span, depth, else_info);
}

/// Run `walk` one level deeper, inside an `if` branch.
fn within_if_branch<R>(extractor: &mut IrExtractor, walk: impl FnOnce(&mut IrExtractor) -> R) -> R {
    extractor.depth += 1;
    let outer = extractor.branch_context.replace(BranchContext::If);
    let result = walk(extractor);
    extractor.branch_context = outer;
    extractor.depth -= 1;
    result
}

/// Walk one link's attributes, condition, and body, and the chain's final
/// `else` block. Return the next link when the `else` is another `if`.
fn visit_link_parts<'ast>(extractor: &mut IrExtractor, link: &'ast ExprIf) -> Option<&'ast ExprIf> {
    for attr in &link.attrs {
        extractor.visit_attribute(attr);
    }
    let scope = extractor.sites.paths.enter(LexicalScope::Block);
    extractor.visit_expr(&link.cond);
    extractor.visit_block(&link.then_branch);
    extractor.sites.paths.restore(scope);
    match link.else_branch.as_ref().map(|(_, branch)| branch.as_ref()) {
        Some(Expr::If(next)) => Some(next),
        Some(branch) => {
            extractor.visit_expr(branch);
            None
        }
        None => None,
    }
}
