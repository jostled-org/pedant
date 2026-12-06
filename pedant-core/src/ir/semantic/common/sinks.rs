//! Capability-sink classification.

use super::file::resolve_call_to_function;
use super::prelude::*;

// ---------------------------------------------------------------------------
// Capability sink classification (shared with taint detection)
// ---------------------------------------------------------------------------

/// Known module segments that indicate a capability sink.
pub(super) const SINK_MODULES: &[(&str, Capability)] = &[
    ("net", Capability::Network),
    ("process", Capability::ProcessExec),
];

/// Classify a resolved function as a capability sink by checking its module path.
pub(super) fn classify_function_as_sink(
    func: ra_ap_hir::Function,
    db: &RootDatabase,
) -> Option<Capability> {
    match_sink_in_module(func.module(db), db)
}

/// Walk a module's ancestors to find a known sink module segment.
pub(super) fn match_sink_in_module(
    module: ra_ap_hir::Module,
    db: &RootDatabase,
) -> Option<Capability> {
    let mut current = Some(module);
    while let Some(m) = current {
        let cap = m
            .name(db)
            .and_then(|name| classify_segment_as_sink(name.as_str()));
        match cap {
            Some(_) => return cap,
            None => current = m.parent(db),
        }
    }
    None
}

/// Check whether a single module name matches a known sink.
pub(super) fn classify_segment_as_sink(name: &str) -> Option<Capability> {
    SINK_MODULES
        .iter()
        .find_map(|(segment, cap)| (*segment == name).then_some(*cap))
}

/// Classify an associated function call by resolving the qualifier type's module.
///
/// Handles calls like `TcpStream::connect` where `resolve_call_to_function`
/// returns `None` but the qualifier resolves to an ADT in a known sink module.
pub(super) fn classify_qualified_call_by_type(
    sema: &Semantics<'_, RootDatabase>,
    call: &ast::CallExpr,
    db: &RootDatabase,
) -> Option<Capability> {
    let expr = call.expr()?;
    let path_expr = ast::PathExpr::cast(expr.syntax().clone())?;
    let path = path_expr.path()?;
    let qualifier = path.qualifier()?;
    let resolution = sema.resolve_path(&qualifier)?;
    match resolution {
        ra_ap_hir::PathResolution::Def(module_def) => {
            let module = module_def_module(module_def, db)?;
            match_sink_in_module(module, db)
        }
        _ => None,
    }
}

/// Get the defining module for a `ModuleDef`.
pub(super) fn module_def_module(
    def: ra_ap_hir::ModuleDef,
    db: &RootDatabase,
) -> Option<ra_ap_hir::Module> {
    match def {
        ra_ap_hir::ModuleDef::Adt(adt) => Some(adt.module(db)),
        ra_ap_hir::ModuleDef::Function(f) => Some(f.module(db)),
        ra_ap_hir::ModuleDef::Module(m) => Some(m),
        ra_ap_hir::ModuleDef::TypeAlias(ta) => Some(ta.module(db)),
        ra_ap_hir::ModuleDef::Trait(t) => Some(t.module(db)),
        _ => None,
    }
}

/// The capability module the call `node` resolves into, for a call or a
/// method call; `None` for any other node.
pub(in crate::ir::semantic) fn call_capability(
    sema: &Semantics<'_, RootDatabase>,
    db: &RootDatabase,
    node: &SyntaxNode,
) -> Option<Capability> {
    match node.kind() {
        SyntaxKind::METHOD_CALL_EXPR => {
            let call = ast::MethodCallExpr::cast(node.clone())?;
            classify_function_as_sink(sema.resolve_method_call(&call)?, db)
        }
        SyntaxKind::CALL_EXPR => {
            path_call_capability(sema, db, &ast::CallExpr::cast(node.clone())?)
        }
        _ => None,
    }
}

/// The capability module a path call resolves into: by its function, or by
/// its qualifier's type when the path names no function rust-analyzer can
/// resolve (`TcpStream::connect`).
fn path_call_capability(
    sema: &Semantics<'_, RootDatabase>,
    db: &RootDatabase,
    call: &ast::CallExpr,
) -> Option<Capability> {
    match resolve_call_to_function(sema, call) {
        Some(func) => classify_function_as_sink(func, db),
        None => classify_qualified_call_by_type(sema, call, db),
    }
}

/// Whether a value of type `ty` is network state rather than data: a type a
/// network module defines (a stream, a socket, an address), behind any
/// references, or such a type as a direct type argument (`io::Result<TcpStream>`).
pub(in crate::ir::semantic) fn is_network_state(
    ty: &ra_ap_hir::Type<'_>,
    db: &RootDatabase,
) -> bool {
    let ty = ty.strip_references();
    std::iter::once(ty.clone())
        .chain(
            ty.type_arguments()
                .map(|argument| argument.strip_references()),
        )
        .filter_map(|it| it.as_adt())
        .any(|adt| match_sink_in_module(adt.module(db), db) == Some(Capability::Network))
}
