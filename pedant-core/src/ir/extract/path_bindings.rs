//! Lexical lookup for capability paths. Items are visible throughout a block.
//! Values introduced by patterns shadow bare calls only after their initializer.
//! These scopes never change the module indices used by project resolution.

use std::collections::BTreeMap;
use std::sync::Arc;

use pedant_types::SymbolKind;

use crate::ir::sites::{PathBinding, ReferenceOrigin, ReferenceSite};
use crate::ir::type_introspection::for_each_pat_ident;

#[derive(Clone, Copy)]
enum Item {
    Import(usize),
    Local,
}

/// Inline modules start fresh. Nested functions inherit items but cannot capture locals.
pub(super) enum LexicalScope {
    Block,
    Function,
    Module,
}

#[derive(Default)]
struct Scope {
    parent: Option<usize>,
    types: BTreeMap<Box<str>, Item>,
    values: BTreeMap<Box<str>, Item>,
    locals: BTreeMap<Box<str>, usize>,
    function: bool,
}

/// The parent and import tables live only until the visitor seals its sites.
pub(super) struct PathScopes {
    scopes: Vec<Scope>,
    current: usize,
    locations: Vec<Option<usize>>,
}

impl PathScopes {
    pub(super) fn new() -> Self {
        Self {
            scopes: vec![Scope::default()],
            current: 0,
            locations: Vec::new(),
        }
    }

    pub(super) fn enter(&mut self, kind: LexicalScope) -> usize {
        let saved = self.current;
        self.current = self.scopes.len();
        self.scopes.push(Scope {
            parent: (!matches!(kind, LexicalScope::Module)).then_some(saved),
            function: matches!(kind, LexicalScope::Function),
            ..Scope::default()
        });
        saved
    }

    pub(super) fn restore(&mut self, saved: usize) {
        self.current = saved;
    }

    pub(super) fn pattern(&mut self, pat: &syn::Pat) {
        for_each_pat_ident(pat, &mut |name| self.local(name));
    }

    pub(super) fn local(&mut self, name: Box<str>) {
        self.scopes[self.current]
            .locals
            .entry(name)
            .or_insert(self.locations.len());
    }

    pub(super) fn declare(&mut self, name: &str, kind: SymbolKind) {
        let scope = &mut self.scopes[self.current];
        match kind {
            SymbolKind::Function | SymbolKind::Constant | SymbolKind::Static => {
                scope.values.insert(name.into(), Item::Local);
            }
            _ => {
                scope.types.insert(name.into(), Item::Local);
            }
        }
    }

    pub(super) fn record(&mut self, site: &ReferenceSite, absolute: bool) {
        let index = self.locations.len();
        self.locations.push((!absolute).then_some(self.current));
        if site.origin() != ReferenceOrigin::Import || site.is_glob() {
            return;
        }
        let path = import_path(site);
        let name = site
            .alias()
            .unwrap_or_else(|| path.rsplit("::").next().unwrap_or(path));
        if matches!(name, "_" | "self") {
            return;
        }
        let scope = &mut self.scopes[self.current];
        for table in [&mut scope.types, &mut scope.values] {
            table
                .entry(Box::from(name))
                .and_modify(|item| *item = Item::Local)
                .or_insert(Item::Import(index));
        }
    }

    fn lookup(&self, index: usize, site: &ReferenceSite) -> Option<Item> {
        let mut location = self.locations[index];
        let mut capture = site.origin() == ReferenceOrigin::CallPath;
        let first = site.text.split("::").next()?;
        while let Some(id) = location {
            let scope = &self.scopes[id];
            let item = scope.lookup(first, index, site.origin(), capture);
            if item.is_some() {
                return item;
            }
            capture &= !scope.function;
            location = scope.parent;
        }
        None
    }

    /// Follow each import chain once. A cycle has no external root.
    pub(super) fn bind(self, sites: &mut [ReferenceSite]) {
        let mut visited = vec![false; sites.len()];
        let mut chain = Vec::new();
        for index in 0..sites.len() {
            if visited[index] || !is_path(&sites[index]) {
                continue;
            }
            self.follow(index, sites, &mut visited, &mut chain);
            while let Some((child, parent)) = chain.pop() {
                sites[child].binding = expand(&sites[parent], &sites[child]);
            }
        }
    }

    fn follow(
        &self,
        mut index: usize,
        sites: &mut [ReferenceSite],
        visited: &mut [bool],
        chain: &mut Vec<(usize, usize)>,
    ) {
        while !visited[index] {
            visited[index] = true;
            let site = &mut sites[index];
            match self.lookup(index, site) {
                Some(Item::Import(parent)) if parent != index => {
                    site.binding = PathBinding::Hidden;
                    chain.push((index, parent));
                    index = parent;
                }
                Some(Item::Local) => {
                    site.binding = PathBinding::Hidden;
                    return;
                }
                _ => return,
            }
        }
    }
}

impl Scope {
    fn lookup(
        &self,
        name: &str,
        index: usize,
        origin: ReferenceOrigin,
        capture: bool,
    ) -> Option<Item> {
        if capture && self.locals.get(name).is_some_and(|start| *start <= index) {
            return Some(Item::Local);
        }
        match origin {
            ReferenceOrigin::CallPath => self.values.get(name).copied(),
            _ => self.types.get(name).copied(),
        }
    }
}

fn is_path(site: &ReferenceSite) -> bool {
    matches!(
        site.origin(),
        ReferenceOrigin::ExpressionPath | ReferenceOrigin::Import | ReferenceOrigin::CallPath
    )
}

fn import_path(site: &ReferenceSite) -> &str {
    site.text.strip_suffix("::self").unwrap_or(&site.text)
}

/// The longest exact operation is four segments (std::fs::File::create).
/// A fifth distinguishes its descendants. Share that key for deeper aliases
/// so a chain of imports cannot copy an ever-growing prefix at every step.
fn expand(parent: &ReferenceSite, site: &ReferenceSite) -> PathBinding {
    if !parent.condition().is_empty() && parent.condition() != site.condition() {
        return PathBinding::Hidden;
    }
    let suffix = import_path(site).split_once("::").map(|(_, suffix)| suffix);
    let prefix = match &parent.binding {
        PathBinding::Hidden => return PathBinding::Hidden,
        PathBinding::Written => import_path(parent),
        PathBinding::Expanded(path) if suffix.is_none() || path.split("::").nth(4).is_some() => {
            return PathBinding::Expanded(Arc::clone(path));
        }
        PathBinding::Expanded(path) => path,
    };
    match suffix {
        Some(rest) => PathBinding::Expanded(Arc::from(format!("{prefix}::{rest}"))),
        None => PathBinding::Expanded(Arc::from(prefix)),
    }
}
