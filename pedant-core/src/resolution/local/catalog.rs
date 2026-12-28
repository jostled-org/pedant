use super::{LocalError, Source};
use pedant_syntax::local::{Binding, Declaration, Site};
use pedant_types::{
    DefinitionHandle, Language, ResolutionReportBuilder, ResolutionUnitHandle, StructureKind,
    SymbolKind,
};
use std::{collections::BTreeMap, sync::Arc};

pub(super) struct Definition<'a> {
    pub handle: DefinitionHandle,
    pub fact: &'a Declaration,
    pub parent: Option<usize>,
    pub qualified: Arc<str>,
    pub kind: SymbolKind,
}
pub(super) struct Catalog<'a> {
    pub files: &'a [Source<'a>],
    pub paths: BTreeMap<&'a str, usize>,
    pub defs: Vec<Definition<'a>>,
    ordinals: BTreeMap<(usize, u32), usize>,
    bindings: BTreeMap<usize, BTreeMap<&'a str, Vec<&'a Binding>>>,
    pub names: BTreeMap<Option<usize>, BTreeMap<Arc<str>, Vec<usize>>>,
}
pub(super) fn qualified(prefix: &str, name: &str) -> String {
    match (prefix, name) {
        ("", _) => name.to_owned(),
        (_, "") => prefix.to_owned(),
        _ => format!("{prefix}.{name}"),
    }
}
pub(super) fn packaged(language: Language) -> bool {
    matches!(
        language,
        Language::Java | Language::Kotlin | Language::CSharp
    )
}
impl<'a> Catalog<'a> {
    pub fn new(files: &'a [Source<'a>]) -> Self {
        Self {
            files,
            paths: BTreeMap::new(),
            defs: Vec::new(),
            ordinals: BTreeMap::new(),
            bindings: BTreeMap::new(),
            names: BTreeMap::new(),
        }
    }
    pub fn binding(&self, id: usize, name: &str, site: &Site) -> Option<&Binding> {
        let at = site.span.byte_range().start;
        self.bindings
            .get(&id)?
            .get(name)?
            .iter()
            .copied()
            .filter(|binding| binding.scope.contains(&at))
            .min_by_key(|binding| binding.scope.len())
    }
    pub fn owner(&self, id: usize, mut ordinal: Option<u32>) -> Result<Option<usize>, LocalError> {
        let file = &self.files[id];
        while let Some(n) = ordinal {
            if let Some(index) = self.ordinals.get(&(id, n)) {
                return Ok(Some(*index));
            }
            let record = file
                .structures
                .get(n as usize)
                .filter(|r| r.name().is_none() && r.owner().is_none_or(|p| p < n))
                .ok_or_else(|| LocalError::Inventory(Arc::clone(&file.path)))?;
            ordinal = record.owner();
        }
        Ok(None)
    }
    pub fn register(
        &mut self,
        id: usize,
        unit: &ResolutionUnitHandle,
        builder: &mut ResolutionReportBuilder,
    ) -> Result<(), LocalError> {
        let file = &self.files[id];
        let invalid = || LocalError::Inventory(Arc::clone(&file.path));
        if self.paths.insert(&file.path, id).is_some() {
            return Err(invalid());
        }
        let bindings = self.bindings.entry(id).or_default();
        for binding in &file.facts.bindings {
            bindings.entry(&binding.name).or_default().push(binding);
        }
        for fact in &file.facts.declarations {
            let record = file
                .structures
                .get(fact.ordinal as usize)
                .filter(|r| {
                    r.span()
                        .byte_range()
                        .contains(&fact.site.span.byte_range().start)
                })
                .ok_or_else(invalid)?;
            let name = record.name().ok_or_else(invalid)?;
            let parent = self.owner(id, record.owner())?;
            let kind = symbol(record.kind()).ok_or_else(invalid)?;
            let handle = builder.add_definition(
                unit,
                kind,
                Arc::from(name),
                file.span(&fact.site),
                parent.map(|n| &self.defs[n].handle),
            )?;
            let prefix = parent.map_or(file.facts.package.as_ref(), |n| &self.defs[n].qualified);
            let scope = qualified(prefix, &fact.qualifier.replace("::", "."));
            let full: Arc<str> = qualified(&scope, &declared_name(name, fact.arity)).into();
            if full.len() > 8192 {
                return Err(LocalError::LookupLimit);
            }
            let index = self.defs.len();
            if self.ordinals.insert((id, fact.ordinal), index).is_some() {
                return Err(invalid());
            }
            let key = (!packaged(file.language)).then_some(id);
            self.names
                .entry(key)
                .or_default()
                .entry(Arc::clone(&full))
                .or_default()
                .push(index);
            self.defs.push(Definition {
                parent,
                handle,
                fact,
                qualified: full,
                kind,
            });
        }
        Ok(())
    }
    pub fn named(&self, id: usize, name: &str) -> &[usize] {
        let key = (!packaged(self.files[id].language)).then_some(id);
        self.names
            .get(&key)
            .and_then(|m| m.get(name))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}
fn symbol(kind: StructureKind) -> Option<SymbolKind> {
    Some(match kind {
        StructureKind::Module => SymbolKind::Module,
        StructureKind::Function => SymbolKind::Function,
        StructureKind::Method => SymbolKind::Method,
        StructureKind::Struct => SymbolKind::Struct,
        StructureKind::Enum => SymbolKind::Enum,
        StructureKind::Union => SymbolKind::Union,
        StructureKind::Trait => SymbolKind::Trait,
        StructureKind::TypeAlias => SymbolKind::TypeAlias,
        StructureKind::Class => SymbolKind::Class,
        StructureKind::Interface => SymbolKind::Interface,
        StructureKind::DefinedType => SymbolKind::DefinedType,
        StructureKind::Constant => SymbolKind::Constant,
        StructureKind::Static => SymbolKind::Static,
        StructureKind::Variable => SymbolKind::Variable,
        StructureKind::Field => SymbolKind::Field,
        StructureKind::Package => SymbolKind::Package,
        StructureKind::Impl => return None,
    })
}

fn declared_name(name: &str, arity: usize) -> String {
    match arity {
        0 => name.replace("::", "."),
        count => format!("{name}`{count}"),
    }
}

/// Match constructed type names by arity without equating their overloads.
/// A terminal method's generic arguments do not participate in owner lookup.
pub(super) fn managed_name(text: &str, receiver: bool) -> String {
    let mut result = String::new();
    let mut depth = 0_u32;
    let mut arity = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, depth) {
            ('<', 0) => {
                depth = 1;
                arity = 1;
            }
            ('<', _) => depth += 1,
            (',', 1) => arity += 1,
            ('>', 1) if receiver || chars.peek() == Some(&'.') => {
                use std::fmt::Write;
                write!(result, "`{arity}").ok();
                depth = 0;
            }
            ('>', _) => depth = depth.saturating_sub(1),
            (_, 0) => result.push(c),
            _ => (),
        }
    }
    result
}
