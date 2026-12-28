use super::{
    LocalError,
    catalog::{Catalog, managed_name, packaged, qualified},
};
use pedant_syntax::local::{Call, Import, Site};
use pedant_types::{Language, ResolutionGap, SymbolKind};
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Targets {
    pub ids: BTreeSet<usize>,
    pub gaps: BTreeSet<ResolutionGap>,
    pub visited: BTreeSet<(usize, Box<str>)>,
    work: usize,
}
impl Targets {
    pub fn gap(&mut self, gap: ResolutionGap) {
        self.gaps.insert(gap);
    }
    pub fn spend(&mut self, count: usize) -> Result<(), LocalError> {
        self.work = self.work.saturating_add(count);
        match self.work > 65536 || self.visited.len() > 512 || self.ids.len() > 1024 {
            true => Err(LocalError::LookupLimit),
            false => Ok(()),
        }
    }
    pub fn add(&mut self, items: &[usize]) -> Result<(), LocalError> {
        self.spend(items.len())?;
        self.ids.extend(items);
        self.spend(0)
    }
}
pub(super) fn native(lang: Language) -> bool {
    matches!(lang, Language::Cpp | Language::Cuda | Language::Hip)
}
pub fn lookup(catalog: &Catalog<'_>, id: usize, call: &Call) -> Result<Targets, LocalError> {
    let mut hits = Targets::default();
    if call.uncertainty == Some(ResolutionGap::DynamicDispatch) {
        return Ok(hits);
    }
    let raw = call
        .callee
        .replace("::", ".")
        .replace("->", ".")
        .replace("?.", ".")
        .replace(char::is_whitespace, "");
    let name = match catalog.files[id].language {
        Language::CSharp => managed_name(&raw, false),
        _ => raw
            .split_once('<')
            .map_or(raw.as_str(), |(head, _)| head)
            .to_owned(),
    };
    let (head, tail) = name.split_once('.').unwrap_or((&name, ""));
    let facts = catalog.files[id].facts;
    if facts.macros.contains(head) {
        hits.gap(ResolutionGap::MacroExpansion);
    }
    let binding = catalog.binding(id, head, &call.site);
    match (binding, head, tail) {
        (Some(_), _, "") => hits.gap(ResolutionGap::DynamicDispatch),
        (_, "this" | "self" | "cls", member) => {
            hits.gap(ResolutionGap::DynamicDispatch);
            lexical(catalog, id, &call.site, member, true, &mut hits)?;
        }
        (Some(bound), _, member) => {
            hits.gap(ResolutionGap::DynamicDispatch);
            receiver(catalog, id, bound, member, &call.site, &mut hits)?;
        }
        _ => search(
            catalog,
            id,
            &call.site,
            name.trim_start_matches('.'),
            &mut hits,
        )?,
    }
    if catalog.files[id].language == Language::Bash && hits.ids.is_empty() && hits.gaps.is_empty() {
        hits.gap(ResolutionGap::ExternalDefinition);
    }
    if hits.ids.is_empty() && !tail.is_empty() && hits.gaps.is_empty() {
        hits.gap(ResolutionGap::DynamicDispatch);
    }
    Ok(hits)
}
fn receiver(
    catalog: &Catalog<'_>,
    id: usize,
    binding: &pedant_syntax::local::Binding,
    member: &str,
    site: &Site,
    hits: &mut Targets,
) -> Result<(), LocalError> {
    if let Some(receiver) = &binding.receiver {
        let receiver = receiver_name(catalog.files[id].language, receiver);
        search(catalog, id, site, &qualified(&receiver, member), hits)?;
    }
    Ok(())
}
fn search(
    catalog: &Catalog<'_>,
    id: usize,
    site: &Site,
    name: &str,
    hits: &mut Targets,
) -> Result<(), LocalError> {
    lexical(catalog, id, site, name, false, hits)?;
    let language = catalog.files[id].language;
    if native(language) || language == Language::Bash {
        super::modules::includes(catalog, id, site, name, hits, 0)?;
    }
    if !hits.ids.is_empty() {
        return Ok(());
    }
    if packaged(language) && name.contains('.') {
        hits.add(catalog.named(id, name))?;
    }
    if native(language) || language == Language::Bash {
        return Ok(());
    }
    for import in &catalog.files[id].facts.imports {
        if !import.type_only && !import.reexport && visible(catalog, id, &import.site, site) {
            super::modules::follow(catalog, id, import, name, hits, 0)?;
        }
    }
    Ok(())
}
fn visible(catalog: &Catalog<'_>, id: usize, import: &Site, call: &Site) -> bool {
    import
        .owner
        .and_then(|n| catalog.files[id].structures.get(n as usize))
        .is_none_or(|r| {
            r.span()
                .byte_range()
                .contains(&call.span.byte_range().start)
        })
}
fn lexical(
    catalog: &Catalog<'_>,
    id: usize,
    site: &Site,
    name: &str,
    member: bool,
    hits: &mut Targets,
) -> Result<(), LocalError> {
    let file = &catalog.files[id];
    let mut current = catalog.owner(id, site.owner)?;
    while let Some(index) = current {
        let def = &catalog.defs[index];
        current = def.parent;
        let class = matches!(
            def.kind,
            SymbolKind::Class | SymbolKind::Struct | SymbolKind::Interface
        );
        if member && !class
            || !member
                && class
                && matches!(
                    file.language,
                    Language::Python | Language::JavaScript | Language::TypeScript
                )
        {
            continue;
        }
        let key = qualified(&def.qualified, name);
        hits.add(catalog.named(id, &key))?;
        if !hits.ids.is_empty() || member {
            return Ok(());
        }
    }
    if member {
        return Ok(());
    }
    let key = qualified(&file.facts.package, name);
    hits.add(catalog.named(id, &key))?;
    if file.language == Language::Bash
        && hits
            .ids
            .iter()
            .any(|n| catalog.defs[*n].fact.site.start > site.start)
    {
        hits.gap(ResolutionGap::ConditionalCompilation);
    }
    Ok(())
}
pub fn imported(catalog: &Catalog<'_>, id: usize, import: &Import) -> Result<Targets, LocalError> {
    let mut hits = Targets::default();
    if import.alias.as_ref() != "*" && !import.type_only {
        super::modules::follow(catalog, id, import, &import.alias, &mut hits, 0)?;
    }
    Ok(hits)
}

fn receiver_name(language: Language, name: &str) -> std::borrow::Cow<'_, str> {
    match language {
        Language::CSharp => managed_name(name, true).into(),
        _ => name.into(),
    }
}
