use std::sync::Arc;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ExprIf, Signature, Type};

use crate::ir::type_introspection::{first_type_name, get_type_span_start};
use pedant_types::SymbolKind;

use crate::pattern::{extract_attribute_text, extract_macro_text};

use crate::ir::facts::{
    AttributeFact, BranchContext, ControlFlowKind, ExternBlockFact, MacroFact, ModuleFact,
    StringLitFact, TypeAliasFact, TypeDefKind, TypeRefContext,
};

use super::super::call_forms::{
    CallSite, push_method_call, receiver_ident, record_method_path, visit_macro_arguments,
};
use super::super::extent::DeclarationExtent;
use super::super::extractor::{IrExtractor, TypeDefinition, ValueItem};
use super::super::impls::impl_fact;
use super::super::locals::record_binding;
use super::super::nesting::{visit_for_loop, visit_if_chain};
use super::super::path_bindings::LexicalScope;
use super::super::site_visitor::{
    current_self_type, current_trait, enter_function, enter_module, leave_function,
    record_expression_path, record_implementation, record_import, record_macro, record_method_call,
    record_receiver, record_struct_literal, record_type_path, type_scope,
};
use super::super::syn_helpers::{
    is_cfg_test_attr, is_pure_forwarder, normalize_visibility, span_from,
};
use super::super::type_edges::{alias_edges, enum_edges, struct_edges, trait_edges, union_edges};
use super::super::type_refs::{record_type, with_type_context};
use super::super::unsafe_sites::{record_unsafe_block, record_unsafe_fn, record_unsafe_impl};

impl<'ast> Visit<'ast> for IrExtractor {
    /// Every type a parameter or the return type writes, nested ones
    /// included, is recorded in that context. Generics and `where` clauses
    /// are body types, as an item's generics are.
    fn visit_signature(&mut self, node: &'ast Signature) {
        if let Some(abi) = &node.abi {
            self.visit_abi(abi);
        }
        self.visit_ident(&node.ident);
        with_type_context(self, Some(TypeRefContext::Body), |this| {
            this.visit_generics(&node.generics);
        });
        with_type_context(self, Some(TypeRefContext::Param), |this| {
            for input in &node.inputs {
                this.visit_fn_arg(input);
            }
            if let Some(variadic) = &node.variadic {
                this.visit_variadic(variadic);
            }
        });
        with_type_context(self, Some(TypeRefContext::Return), |this| {
            this.visit_return_type(&node.output);
        });
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        record_unsafe_fn(self, &node.sig);
        self.with_cfg_gates(&node.attrs, |this| {
            let entry = enter_function(this, &node.sig, &node.attrs, None, node.extent());
            let fn_index = this.visit_fn_body(&node.sig, &node.block, false, true, |inner| {
                syn::visit::visit_item_fn(inner, node);
            });
            this.functions[fn_index].visibility = normalize_visibility(&node.vis);
            leave_function(this, entry);
        });
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        record_unsafe_fn(self, &node.sig);
        self.with_cfg_gates(&node.attrs, |this| {
            let owner = current_self_type(this);
            let entry = enter_function(this, &node.sig, &node.attrs, owner, node.extent());
            let fn_index = this.visit_fn_body(&node.sig, &node.block, true, false, |inner| {
                syn::visit::visit_impl_item_fn(inner, node);
            });
            this.functions[fn_index].visibility = normalize_visibility(&node.vis);
            // Only inherent impls (is_trait_impl == false) contribute to a type's
            // own method surface.
            if let Some((self_type, false)) = &this.current_impl {
                this.functions[fn_index].inherent_method_of = Some(Arc::clone(self_type));
            }
            this.functions[fn_index].is_pure_forwarder = is_pure_forwarder(&node.block);
            leave_function(this, entry);
        });
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.with_cfg_gates(&node.attrs, |this| {
            let owner = current_trait(this);
            let entry = enter_function(this, &node.sig, &node.attrs, owner, node.extent());
            match &node.default {
                Some(body) => {
                    record_unsafe_fn(this, &node.sig);
                    this.visit_fn_body(&node.sig, body, true, false, |inner| {
                        syn::visit::visit_trait_item_fn(inner, node);
                    });
                }
                // A bodiless declaration is still a callable in the inventory,
                // so its own attributes and signature name it as their owner
                // exactly as a defaulted method's do.
                None => {
                    let fn_index = this.push_fn(&node.sig, true);
                    let saved = this.fn_scope.enter(fn_index);
                    syn::visit::visit_trait_item_fn(this, node);
                    this.fn_scope.leave(saved);
                }
            }
            leave_function(this, entry);
        });
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let scope = self.sites.paths.enter(LexicalScope::Block);
        syn::visit::visit_block(self, node);
        self.sites.paths.restore(scope);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        let scope = self.sites.paths.enter(LexicalScope::Block);
        self.sites.paths.pattern(&node.pat);
        syn::visit::visit_arm(self, node);
        self.sites.paths.restore(scope);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        syn::visit::visit_expr_let(self, node);
        self.sites.paths.pattern(&node.pat);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        visit_if_chain(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let span = span_from(node.match_token.span.start());

        self.push_control_flow(ControlFlowKind::Match, span, self.depth + 1, None);

        self.depth += 1;
        let old_context = self.branch_context;
        self.branch_context = Some(BranchContext::Match);
        syn::visit::visit_expr_match(self, node);
        self.branch_context = old_context;
        self.depth -= 1;
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        visit_for_loop(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        let span = span_from(node.while_token.span.start());
        self.visit_loop_body(ControlFlowKind::WhileLoop, span, |s| {
            let scope = s.sites.paths.enter(LexicalScope::Block);
            syn::visit::visit_expr_while(s, node);
            s.sites.paths.restore(scope);
        });
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        let span = span_from(node.loop_token.span.start());
        self.visit_loop_body(ControlFlowKind::Loop, span, |s| {
            syn::visit::visit_expr_loop(s, node);
        });
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let span = span_from(node.inputs_begin.span.start());

        // A closure is a value, not a control-flow nesting level: a combinator
        // chain like `.or_else(|| …).map(|pos| …)` is flat code. Record the fact
        // at the current depth so structural fingerprints still see the closure,
        // but don't increment — control flow *inside* the body counts from here.
        self.push_control_flow(ControlFlowKind::Closure, span, self.depth, None);
        let scope = self.sites.paths.enter(LexicalScope::Block);
        for input in &node.inputs {
            self.sites.paths.pattern(input);
        }
        syn::visit::visit_expr_closure(self, node);
        self.sites.paths.restore(scope);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        record_unsafe_block(self, node.unsafe_token.span.start());
        syn::visit::visit_expr_unsafe(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        record_unsafe_impl(self, node.unsafety);

        let span = span_from(get_type_span_start(&node.self_ty));

        let Some(self_name) = first_type_name(&node.self_ty) else {
            self.within_impl_block(node, |this| {
                syn::visit::visit_item_impl(this, node);
            });
            return;
        };

        // The block's own attributes are not on the gate stack yet.
        let cfg_predicates = self.cfg_predicates_with(&node.attrs);
        let fact = impl_fact(node, (&self_name, span, cfg_predicates));
        let is_trait_impl = fact.trait_name.is_some();
        self.impl_blocks.push(fact);

        let saved_impl = self.current_impl.replace((self_name, is_trait_impl));
        self.within_impl_block(node, |this| {
            record_implementation(this, node);
            syn::visit::visit_item_impl(this, node);
        });
        self.current_impl = saved_impl;
    }

    type_definitions! {
        visit_item_struct(syn::ItemStruct) => Struct via struct_edges;
        visit_item_enum(syn::ItemEnum) => Enum via enum_edges;
        visit_item_union(syn::ItemUnion) => Union via union_edges;
    }

    /// A trait carries its own name into the items it declares, so the row
    /// scaffolding is wrapped rather than written out a fourth time.
    ///
    /// The scope and fact table share one name handle.
    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let name = type_scope(&node.ident);
        let saved_trait = self.current_trait.replace(Arc::clone(&name));
        self.visit_type_def(
            TypeDefinition {
                ident: &node.ident,
                name,
                kind: TypeDefKind::Trait,
                visibility: &node.vis,
                attrs: &node.attrs,
                declaration: node.extent(),
            },
            |name| trait_edges(node, name),
            |s| syn::visit::visit_item_trait(s, node),
        );
        self.current_trait = saved_trait;
    }

    value_items! {
        free {
            visit_item_const(syn::ItemConst) => Constant;
            visit_item_static(syn::ItemStatic) => Static;
        }
        owned {
            visit_impl_item_const(syn::ImplItemConst) => Constant owned_by current_self_type;
            visit_impl_item_type(syn::ImplItemType) => TypeAlias owned_by current_self_type;
            visit_trait_item_const(syn::TraitItemConst) => Constant owned_by current_trait;
            visit_trait_item_type(syn::TraitItemType) => TypeAlias owned_by current_trait;
        }
    }

    /// A free type alias states relationship edges before it states a site, so
    /// it carries that one extra line rather than joining the table above.
    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        let name = type_scope(&node.ident);
        self.type_aliases.push(TypeAliasFact {
            edges: alias_edges(node, &name),
            name,
        });
        self.visit_value_item(
            ValueItem {
                ident: &node.ident,
                kind: SymbolKind::TypeAlias,
                attrs: &node.attrs,
                associated_with: None,
                declaration: node.extent(),
            },
            |this| syn::visit::visit_item_type(this, node),
        );
    }

    /// The import sites come from the one use-tree walk in `record_import`.
    /// The default walk then reaches the item's attributes, doc comments
    /// included; nothing in the tree or visibility records a second site.
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        record_import(self, node);
        syn::visit::visit_item_use(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let callee = match node.func.as_ref() {
            syn::Expr::Path(path) => {
                record_expression_path(self, &path.path, true);
                record_method_path(self, path, node.args.first());
                true
            }
            _ => false,
        };
        let saved = std::mem::replace(&mut self.in_callee, callee);
        syn::visit::visit_expr_call(self, node);
        self.in_callee = saved;
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        match self.in_callee {
            true => self.in_callee = false,
            false => {
                record_expression_path(self, &node.path, false);
                record_method_path(self, node, None);
            }
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        record_type_path(self, node);
        syn::visit::visit_type_path(self, node);
    }

    /// A receiver records no type reference: `&self` writes no type.
    fn visit_receiver(&mut self, node: &'ast syn::Receiver) {
        record_receiver(self, node);
        with_type_context(self, None, |this| {
            syn::visit::visit_receiver(this, node);
        });
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        self.with_cfg_gates(&node.attrs, |this| {
            record_binding(this, node);
            syn::visit::visit_local(this, node);
            this.sites.paths.pattern(&node.pat);
        });
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        let is_arithmetic = matches!(
            node.op,
            syn::BinOp::Add(_) | syn::BinOp::Sub(_) | syn::BinOp::Mul(_) | syn::BinOp::Div(_)
        );
        if let (true, Some(fn_idx)) = (is_arithmetic, self.fn_scope.current()) {
            self.functions[fn_idx].has_arithmetic = true;
        }
        syn::visit::visit_expr_binary(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        let Some(last_seg) = node.path().segments.last() else {
            syn::visit::visit_attribute(self, node);
            return;
        };
        let text = extract_attribute_text(node);
        let span = span_from(node.pound_token.spans[0].start());
        let name: Box<str> = last_seg.ident.to_string().into_boxed_str();

        self.attributes.push(AttributeFact {
            text,
            span,
            name,
            containing_fn: self.fn_scope.current(),
        });

        syn::visit::visit_attribute(self, node);
    }

    /// Every type is recorded, nested ones included, in the context the
    /// enclosing position sets.
    fn visit_type(&mut self, node: &'ast Type) {
        // Body type collection is scoped to items nested inside a function.
        match (self.item_depth, node) {
            (0, _) => {}
            (_, Type::Path(tp)) => self.fn_scope.collect_body_type(&tp.path),
            _ => {}
        }
        record_type(self, node, |this| syn::visit::visit_type(this, node));
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        with_type_context(self, Some(TypeRefContext::Field), |this| {
            syn::visit::visit_field(this, node);
        });
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        record_struct_literal(self, node);
        match self.item_depth {
            0 => {}
            _ => self.fn_scope.collect_body_type(&node.path),
        }
        syn::visit::visit_expr_struct(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        record_method_call(self, node);
        push_method_call(
            self,
            CallSite {
                method: &node.method,
                span: span_from(node.dot_token.span.start()),
                receiver_ident: receiver_ident(&node.receiver),
                receiver_span: span_from(node.receiver.span().start()),
                receiver_type: None,
            },
        );

        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let Some(first_seg) = node.path.segments.first() else {
            return;
        };
        let span = span_from(first_seg.ident.span().start());
        let text = extract_macro_text(node);

        record_macro(self, node);
        self.macro_invocations.push(MacroFact { text, span });

        syn::visit::visit_macro(self, node);
        visit_macro_arguments(self, node);
    }

    fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
        if let syn::Lit::Str(ref lit_str) = node.lit {
            let value: Box<str> = lit_str.value().into_boxed_str();
            self.string_literals.push(StringLitFact {
                value,
                span: span_from(lit_str.span().start()),
                containing_fn: self.fn_scope.current(),
            });
        }
        syn::visit::visit_expr_lit(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        let start = node.abi.extern_token.span.start();
        self.extern_blocks.push(ExternBlockFact {
            span: span_from(start),
            containing_fn: self.fn_scope.current(),
        });
        syn::visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let has_cfg_test = node.attrs.iter().any(is_cfg_test_attr);
        let span = span_from(node.mod_token.span.start());
        self.modules.push(ModuleFact {
            name: node.ident.to_string().into_boxed_str(),
            span,
            is_cfg_test: has_cfg_test,
            cfg_predicates: self.cfg_predicates_with(&node.attrs),
        });
        self.with_cfg_gates(&node.attrs, |this| {
            let saved = enter_module(this, node, node.extent());
            let lexical = this.sites.paths.enter(LexicalScope::Module);
            syn::visit::visit_item_mod(this, node);
            this.sites.paths.restore(lexical);
            this.sites.restore(saved);
        });
    }
}
