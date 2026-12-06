//! Cached file-level semantic analysis.
//!
//! `SemanticFileAnalysis` is the primary semantic boundary. For one file, it
//! owns every derived fact that the per-query API previously rebuilt on each
//! call: function entries, the reachability set, per-function data flow facts,
//! resolved types, a flat aggregate of all flows, and the definition edges
//! resolution promotes through. Constructed once by
//! `SemanticContext::analyze_file`, then cached and shared via `Arc`.
//!
//! The calls between definitions are not among them. They are derived while
//! the file is walked, consumed once to compute reachability, and dropped: a
//! call names a definition only within this file, so it stays detector input
//! and is never a graph surface.
//!
//! Every function is identified by its definition, not its bare name: two
//! `acquire` methods on two types are two functions to lock ordering,
//! reachability, and `function`.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;

use ra_ap_hir::{DisplayTarget, Semantics};
use ra_ap_ide::RootDatabase;
use ra_ap_syntax::{AstNode, SyntaxKind, ast};

use super::super::facts::DataFlowFact;
use super::common::{Callee, FnContext, FnEntry, FnSpans, FnTarget, ParsedFile, format_type};
use super::function_summary::{FunctionAnalysisSummary, FunctionSummaryData, run_detectors};
use super::targets::{self, SemanticEdge};
use super::{concurrency, reachability};

/// Cached file-level semantic analysis.
///
/// Immutable after construction. Collections use `Box<[T]>` or `Arc<[T]>`
/// depending on whether downstream consumers share ownership. Per-function
/// summaries are index-aligned with the function entries, one per
/// definition in source order, so definitions that share a name or a path
/// each keep their own.
///
/// Positions are rust-analyzer's: 1-based lines and 0-based UTF-8 byte
/// columns. Extraction converts the data flows it copies into the IR to the
/// IR's character columns.
pub struct SemanticFileAnalysis {
    semantic_edges: Box<[SemanticEdge]>,
    fn_entries: FnSpans,
    /// Indices into `fn_entries` of the definitions reachable from an entry point.
    reachable: BTreeSet<usize>,
    data_flows: Arc<[DataFlowFact]>,
    fn_summaries: Box<[FunctionSummaryData]>,
    /// Eagerly resolved types keyed by `(line, column)` (1-based line, 0-based col).
    resolved_types: BTreeMap<(usize, usize), ResolvedType>,
    /// The text the analysis read: every position above counts into it.
    text: Arc<str>,
}

/// What rust-analyzer resolved one type position to.
struct ResolvedType {
    /// The type's display text.
    display: Box<str>,
    /// Whether the type implements `Copy`, by rust-analyzer's trait solver:
    /// a primitive, a shared reference, or a type that derives or implements
    /// `Copy`.
    is_copy: bool,
}

impl ResolvedType {
    /// The display text and `Copy` answer of `ty`.
    fn of(ty: &ra_ap_hir::Type<'_>, db: &RootDatabase, display_target: DisplayTarget) -> Self {
        Self {
            display: format_type(ty, db, display_target),
            is_copy: ty.is_copy(db),
        }
    }
}

impl SemanticFileAnalysis {
    /// Build a complete file analysis from a parsed file context.
    ///
    /// One traversal of the file's functions builds `FnContext` per function,
    /// deriving the reachability call pairs, function entries, data flow facts,
    /// and detector outputs from the same precomputed state. Type resolution is
    /// eagerly cached. No subsequent parse is needed.
    pub(super) fn build(pf: &ParsedFile<'_>) -> Self {
        let mut calls: Vec<(usize, Callee)> = Vec::new();
        let mut fn_entries: Vec<FnEntry> = Vec::new();
        let mut fn_targets: Vec<FnTarget> = Vec::new();
        let mut fn_summaries: Vec<FunctionSummaryData> = Vec::new();
        let mut all_flows: Vec<DataFlowFact> = Vec::new();
        let mut resolved_types: BTreeMap<(usize, usize), ResolvedType> = BTreeMap::new();

        // Compute display target once for the file (all functions share it).
        let display_target = Some(pf.display_target);

        // Track function syntax ranges to skip during module-level type resolution.
        let mut fn_ranges: Vec<ra_ap_syntax::TextRange> = Vec::new();

        for fn_node in pf.tree.syntax().descendants().filter_map(ast::Fn::cast) {
            let fn_range = fn_node.syntax().text_range();
            fn_ranges.push(fn_range);

            let Some(ctx) = FnContext::build(pf, &fn_node) else {
                continue;
            };

            // Each resolved call, made by the definition about to be pushed.
            let caller = fn_entries.len();
            calls.extend(ctx.callees().map(|callee| (caller, callee)));

            let ranges = run_detectors(&ctx, &mut all_flows);

            // Resolve types from this function's syntax tree.
            if let Some(dt) = display_target {
                resolve_types_in_subtree(pf, fn_node.syntax(), dt, &mut resolved_types);
            }

            let (entry, target, lock_acquisitions) = ctx.into_entry_data();
            fn_entries.push(entry);
            fn_targets.push(target);
            fn_summaries.push(ranges.into_summary(lock_acquisitions));
        }

        let fn_entries = FnSpans::new(fn_entries.into_boxed_slice());
        let fn_summaries = fn_summaries.into_boxed_slice();
        let reachable =
            reachability::reachable_definitions(fn_entries.entries(), &fn_targets, &calls);

        // File-level lock ordering analysis from precomputed summaries.
        let lock_ordering = concurrency::detect_lock_ordering(fn_entries.entries(), &fn_summaries);
        all_flows.extend(lock_ordering.into_vec());

        let data_flows: Arc<[DataFlowFact]> = all_flows.into();

        // Module-level type resolution: skip nodes inside function syntax ranges.
        if let Some(dt) = display_target {
            resolve_module_level_types(pf, dt, &fn_ranges, &mut resolved_types);
        }

        Self {
            semantic_edges: targets::collect(pf),
            fn_entries,
            reachable,
            data_flows,
            fn_summaries,
            resolved_types,
            text: Arc::clone(&pf.text),
        }
    }

    /// Whether this analysis read exactly `text`.
    ///
    /// The workspace loads each file's text once. When the file changes
    /// afterwards, this analysis describes the loaded text, not the new one:
    /// its positions, types, and flows say nothing true about the new text.
    pub fn is_analysis_of(&self, text: &str) -> bool {
        *self.text == *text
    }

    /// The definition edges this file states, taken while it was analyzed.
    pub(super) fn semantic_edges(&self) -> &[SemanticEdge] {
        &self.semantic_edges
    }

    /// All data flow facts detected in this file (taint, quality, perf, concurrency).
    ///
    /// Returns a shared `Arc` — callers that need ownership clone the `Arc`,
    /// not the individual facts.
    pub fn data_flows(&self) -> &Arc<[DataFlowFact]> {
        &self.data_flows
    }

    /// Borrowed view into the precomputed semantic summary of the function
    /// at `path`.
    ///
    /// `path` names the definition within the file: each enclosing inline
    /// module, trait, `impl`, and function, outermost first, then the
    /// function's name, joined by `::`. An `impl` is its self type as the
    /// source spells it, or `<Type as Trait>` for a trait `impl`: a free
    /// function is `run`, an inherent method `Locker::acquire`, a trait
    /// method `<Locker as Drop>::drop`, a function in `mod net` is
    /// `net::fetch`.
    ///
    /// Returns `None` when no function at `path` has a body (e.g., trait
    /// method declarations), and when several do (e.g., `#[cfg]`
    /// alternatives): a path that names more than one definition names none
    /// of them.
    pub fn function(&self, path: &str) -> Option<FunctionAnalysisSummary<'_>> {
        let mut matches = self
            .fn_entries
            .entries()
            .iter()
            .zip(self.fn_summaries.iter())
            .filter(|(entry, _)| &*entry.path == path);
        let (_, data) = matches.next()?;
        match matches.next() {
            Some(_) => None,
            None => Some(FunctionAnalysisSummary::new(data, &self.data_flows)),
        }
    }

    /// Resolve the type at a `(line, column)` position from the cached table.
    ///
    /// Uses 1-based line numbers and 0-based column offsets. Returns `None`
    /// when the position was not resolvable during file analysis construction.
    pub fn resolve_type(&self, line: usize, column: usize) -> Option<&str> {
        self.resolved_types
            .get(&(line, column))
            .map(|resolved| &*resolved.display)
    }

    /// Whether the type resolved at a `(line, column)` position implements
    /// `Copy`, as rust-analyzer's trait solver answers it.
    ///
    /// Same coordinates as [`Self::resolve_type`]. Returns `None` when the
    /// position was not resolvable.
    pub fn resolved_type_is_copy(&self, line: usize, column: usize) -> Option<bool> {
        self.resolved_types
            .get(&(line, column))
            .map(|resolved| resolved.is_copy)
    }

    /// Check whether a line falls within a function reachable from entry points.
    pub fn is_line_reachable(&self, line: usize) -> bool {
        reachability::is_line_in_reachable_fn(&self.fn_entries, &self.reachable, line)
    }

    /// Batch reachability check: one `bool` per input line.
    pub fn check_reachability_batch(&self, lines: &[usize]) -> Box<[bool]> {
        lines
            .iter()
            .map(|&line| self.is_line_reachable(line))
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }
}

/// Resolve type-bearing positions within a syntax subtree (function or item).
fn resolve_types_in_subtree(
    pf: &ParsedFile<'_>,
    root: &ra_ap_syntax::SyntaxNode,
    display_target: DisplayTarget,
    resolved: &mut BTreeMap<(usize, usize), ResolvedType>,
) {
    for node in root.descendants() {
        resolve_type_bearing_node(pf, &node, display_target, resolved);
    }
}

/// Resolve module-level type-bearing positions, skipping function syntax ranges.
///
/// Function-scoped types are already resolved during the per-function loop.
fn resolve_module_level_types(
    pf: &ParsedFile<'_>,
    display_target: DisplayTarget,
    fn_ranges: &[ra_ap_syntax::TextRange],
    resolved: &mut BTreeMap<(usize, usize), ResolvedType>,
) {
    for node in pf.tree.syntax().descendants() {
        let range = node.text_range();
        if fn_ranges.iter().any(|fr| fr.contains_range(range)) {
            continue;
        }
        resolve_type_bearing_node(pf, &node, display_target, resolved);
    }
}

/// Classify and resolve a single type-bearing syntax node.
fn resolve_type_bearing_node(
    pf: &ParsedFile<'_>,
    node: &ra_ap_syntax::SyntaxNode,
    display_target: DisplayTarget,
    resolved: &mut BTreeMap<(usize, usize), ResolvedType>,
) {
    match node.kind() {
        SyntaxKind::LET_STMT => {
            resolve_let_stmt_type(pf, node, display_target, resolved);
        }
        SyntaxKind::PATH_TYPE
        | SyntaxKind::TUPLE_TYPE
        | SyntaxKind::ARRAY_TYPE
        | SyntaxKind::SLICE_TYPE
        | SyntaxKind::REF_TYPE
        | SyntaxKind::PTR_TYPE => {
            resolve_type_node(pf, node, display_target, resolved);
        }
        _ => {}
    }
}

/// Resolve the type annotation on a let statement and cache at the annotation's position.
fn resolve_let_stmt_type(
    pf: &ParsedFile<'_>,
    node: &ra_ap_syntax::SyntaxNode,
    display_target: DisplayTarget,
    resolved: &mut BTreeMap<(usize, usize), ResolvedType>,
) {
    let Some(let_stmt) = ast::LetStmt::cast(node.clone()) else {
        return;
    };

    // Resolve from initializer expression type.
    let init_resolved = let_stmt.initializer().and_then(|init| {
        let resolved_type = resolve_expr_type(&pf.sema, &init, pf.db, display_target)?;
        let lc = pf.line_index.line_col(init.syntax().text_range().start());
        Some(((lc.line + 1) as usize, lc.col as usize, resolved_type))
    });
    if let Some((line, col, resolved_type)) = init_resolved {
        resolved.insert((line, col), resolved_type);
    }

    // Resolve from type annotation if present.
    let ann_resolved = let_stmt.ty().and_then(|ty| {
        let resolved_type = resolve_ast_type(&pf.sema, &ty, pf.db, display_target)?;
        let lc = pf.line_index.line_col(ty.syntax().text_range().start());
        Some(((lc.line + 1) as usize, lc.col as usize, resolved_type))
    });
    if let Some((line, col, resolved_type)) = ann_resolved {
        resolved.insert((line, col), resolved_type);
    }
}

/// Resolve a standalone type syntax node.
fn resolve_type_node(
    pf: &ParsedFile<'_>,
    node: &ra_ap_syntax::SyntaxNode,
    display_target: DisplayTarget,
    resolved: &mut BTreeMap<(usize, usize), ResolvedType>,
) {
    let Some(ty) = ast::Type::cast(node.clone()) else {
        return;
    };
    let Some(resolved_type) = resolve_ast_type(&pf.sema, &ty, pf.db, display_target) else {
        return;
    };
    let range = ty.syntax().text_range();
    let lc = pf.line_index.line_col(range.start());
    resolved.insert(((lc.line + 1) as usize, lc.col as usize), resolved_type);
}

/// Resolve an expression's type.
fn resolve_expr_type(
    sema: &Semantics<'_, RootDatabase>,
    expr: &ast::Expr,
    db: &RootDatabase,
    display_target: DisplayTarget,
) -> Option<ResolvedType> {
    let ty_info = sema.type_of_expr(expr)?;
    Some(ResolvedType::of(&ty_info.original, db, display_target))
}

/// Resolve an AST type node.
fn resolve_ast_type(
    sema: &Semantics<'_, RootDatabase>,
    ty: &ast::Type,
    db: &RootDatabase,
    display_target: DisplayTarget,
) -> Option<ResolvedType> {
    sema.resolve_type(ty)
        .map(|resolved| ResolvedType::of(&resolved, db, display_target))
        .or_else(|| resolve_path_type(sema, ty, db, display_target))
}

/// Resolve a path type by looking up the path definition.
fn resolve_path_type(
    sema: &Semantics<'_, RootDatabase>,
    ty: &ast::Type,
    db: &RootDatabase,
    display_target: DisplayTarget,
) -> Option<ResolvedType> {
    let ast::Type::PathType(p) = ty else {
        return None;
    };
    let path = p.path()?;
    let resolution = sema.resolve_path(&path)?;
    match resolution {
        ra_ap_hir::PathResolution::Def(module_def) => {
            resolve_module_def_type(module_def, db, display_target)
        }
        _ => None,
    }
}

/// Get the type representation for a module-level definition.
fn resolve_module_def_type(
    def: ra_ap_hir::ModuleDef,
    db: &RootDatabase,
    display_target: DisplayTarget,
) -> Option<ResolvedType> {
    match def {
        ra_ap_hir::ModuleDef::TypeAlias(alias) => {
            Some(ResolvedType::of(&alias.ty(db), db, display_target))
        }
        ra_ap_hir::ModuleDef::Adt(adt) => Some(ResolvedType::of(&adt.ty(db), db, display_target)),
        ra_ap_hir::ModuleDef::BuiltinType(builtin) => Some(ResolvedType {
            display: builtin.name().as_str().into(),
            is_copy: builtin.ty(db).is_copy(db),
        }),
        _ => None,
    }
}
