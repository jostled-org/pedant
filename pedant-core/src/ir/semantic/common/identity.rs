//! The identity of one function definition within a file.
//!
//! A bare name does not identify a function: two types may each have an
//! `acquire` method, and a private method may share a public one's name. A
//! definition is named by its qualified path (`Type::method`, `module::fn`)
//! and told apart from a same-path definition by its lines. A call names the
//! definition rust-analyzer resolves it to, not every definition that shares
//! the callee's name.

use ra_ap_hir::AsAssocItem;

use super::prelude::*;

/// What a call must resolve to for it to reach one definition.
pub(in crate::ir::semantic) struct FnTarget {
    /// The definition's own name.
    pub(in crate::ir::semantic) name: Box<str>,
    /// The definition, when rust-analyzer can name it.
    function: Option<ra_ap_hir::Function>,
    /// The trait whose method this definition implements, when it sits in a
    /// trait `impl`: a call resolved only to the trait's declaration may
    /// dispatch here.
    implements: Option<ra_ap_hir::Trait>,
}

impl FnTarget {
    /// The target of the definition `fn_node`, named `name`.
    pub(in crate::ir::semantic) fn of(
        sema: &Semantics<'_, RootDatabase>,
        db: &RootDatabase,
        fn_node: &ast::Fn,
        name: &str,
    ) -> Self {
        let function = sema.to_fn_def(fn_node);
        let implements = function.and_then(|it| match container_of(it, db)? {
            ra_ap_hir::AssocItemContainer::Impl(owner) => owner.trait_(db),
            ra_ap_hir::AssocItemContainer::Trait(_) => None,
        });
        Self {
            name: Box::from(name),
            function,
            implements,
        }
    }

    /// Whether a call to `callee` can run this definition.
    ///
    /// The caller has already matched the names.
    pub(in crate::ir::semantic) fn answers(&self, callee: &Callee) -> bool {
        let same_definition = self.function == Some(callee.function);
        let dispatches_here = callee.declared_in.is_some() && self.implements == callee.declared_in;
        same_definition || dispatches_here
    }
}

/// The function one call resolves to.
pub(in crate::ir::semantic) struct Callee {
    /// The callee's name.
    pub(in crate::ir::semantic) name: Box<str>,
    /// The resolved function.
    function: ra_ap_hir::Function,
    /// The trait that declares the function, when the call resolved only to
    /// a trait's declaration rather than to one `impl`'s method.
    declared_in: Option<ra_ap_hir::Trait>,
}

impl Callee {
    /// The callee `function`, named `name`.
    pub(in crate::ir::semantic) fn of(
        function: ra_ap_hir::Function,
        name: &str,
        db: &RootDatabase,
    ) -> Self {
        let declared_in = match container_of(function, db) {
            Some(ra_ap_hir::AssocItemContainer::Trait(owner)) => Some(owner),
            Some(ra_ap_hir::AssocItemContainer::Impl(_)) | None => None,
        };
        Self {
            name: Box::from(name),
            function,
            declared_in,
        }
    }
}

/// The trait or `impl` a function belongs to; `None` for a free function.
fn container_of(
    function: ra_ap_hir::Function,
    db: &RootDatabase,
) -> Option<ra_ap_hir::AssocItemContainer> {
    function.as_assoc_item(db).map(|item| item.container(db))
}

/// The path that names the definition `fn_node`, called `name`, within its
/// file: each enclosing inline module, trait, `impl`, and function, outermost
/// first, then `name`.
pub(in crate::ir::semantic) fn qualified_path(fn_node: &ast::Fn, name: &str) -> Box<str> {
    let mut segments: Vec<Box<str>> = fn_node
        .syntax()
        .ancestors()
        .skip(1)
        .filter_map(|node| scope_segment(&node))
        .collect();
    segments.reverse();
    segments.push(Box::from(name));
    segments.join("::").into_boxed_str()
}

/// The path segment one enclosing scope adds, or `None` for a node that
/// names no scope (a block, a `const` initializer, the file).
fn scope_segment(node: &SyntaxNode) -> Option<Box<str>> {
    match node.kind() {
        SyntaxKind::MODULE => name_text(ast::Module::cast(node.clone())?.name()),
        SyntaxKind::TRAIT => name_text(ast::Trait::cast(node.clone())?.name()),
        SyntaxKind::FN => name_text(ast::Fn::cast(node.clone())?.name()),
        SyntaxKind::IMPL => impl_segment(&ast::Impl::cast(node.clone())?),
        _ => None,
    }
}

/// The text of a declared name.
fn name_text(name: Option<ast::Name>) -> Option<Box<str>> {
    name.map(|it| Box::from(it.text()))
}

/// `Type` for an inherent `impl`, `<Type as Trait>` for a trait `impl`, each
/// spelled as the source writes it.
fn impl_segment(owner: &ast::Impl) -> Option<Box<str>> {
    let self_type = owner.self_ty()?.syntax().text().to_string();
    match owner.trait_() {
        Some(implemented) => {
            Some(format!("<{self_type} as {}>", implemented.syntax().text()).into_boxed_str())
        }
        None => Some(self_type.into_boxed_str()),
    }
}
