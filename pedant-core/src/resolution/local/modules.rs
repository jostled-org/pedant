use super::{
    LocalError,
    catalog::{Catalog, packaged, qualified},
    lookup::Targets,
};
use pedant_syntax::local::{Import, Site};
use pedant_types::{Language, ResolutionGap};

/// Resolve a literal include within a snapshot. Reject absolute paths and root escapes.
pub fn included_path(source: &str, path: &str) -> Option<String> {
    normalized(directory(source), path)
}
fn normalized(base: &str, path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains(['\\', '$']) {
        return None;
    }
    let mut parts: Vec<_> = base.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}
fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}
fn script_module(catalog: &Catalog<'_>, id: usize, path: &str) -> Option<usize> {
    if !path.starts_with('.') {
        return None;
    }
    let path = normalized(directory(&catalog.files[id].path), path)?;
    let stem = path.strip_suffix(".js").unwrap_or(&path);
    [
        "",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mts",
        ".mjs",
        ".cts",
        ".cjs",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
    ]
    .iter()
    .find_map(|ext| catalog.paths.get(format!("{stem}{ext}").as_str()).copied())
}
pub fn includes(
    catalog: &Catalog<'_>,
    id: usize,
    site: &Site,
    name: &str,
    hits: &mut Targets,
    depth: usize,
) -> Result<(), LocalError> {
    if depth > 64 {
        return Err(LocalError::LookupLimit);
    }
    if !hits.visited.insert((id, name.into())) {
        return Ok(());
    }
    let file = &catalog.files[id];
    hits.spend(file.facts.imports.len())?;
    for import in &file.facts.imports {
        if import.module.is_empty() || depth == 0 && import.site.start > site.start {
            continue;
        }
        let path = included_path(&file.path, &import.module);
        let target = match path.as_deref().and_then(|p| catalog.paths.get(p)).copied() {
            Some(target) => target,
            None => continue,
        };
        if catalog.files[target].facts.macros.contains(name) {
            hits.gap(ResolutionGap::MacroExpansion);
        }
        let before = hits.ids.len();
        hits.add(catalog.named(target, name))?;
        includes(catalog, target, &import.site, name, hits, depth + 1)?;
        if (file.language == Language::Bash || import.site.owner.is_some())
            && hits.ids.len() > before
        {
            hits.gap(ResolutionGap::ConditionalCompilation);
        }
    }
    Ok(())
}
pub fn follow(
    catalog: &Catalog<'_>,
    id: usize,
    import: &Import,
    name: &str,
    hits: &mut Targets,
    depth: usize,
) -> Result<(), LocalError> {
    let language = catalog.files[id].language;
    let tail = match name.strip_prefix(import.alias.as_ref()) {
        Some("") => "",
        Some(rest) if rest.starts_with('.') => rest.trim_start_matches('.'),
        _ if import.alias.as_ref() == "*" => name,
        _ => return Ok(()),
    };
    if import.require
        && (catalog.binding(id, "require", &import.site).is_some()
            || !catalog.named(id, "require").is_empty())
    {
        hits.gap(ResolutionGap::DynamicDispatch);
        return Ok(());
    }
    let actual = match import.original.as_ref() {
        "*" if packaged(language) => qualified(import.module.trim_end_matches(".*"), tail),
        "*" if import.require && tail.is_empty() => "default".to_owned(),
        "*" => tail.to_owned(),
        path if packaged(language) && path.ends_with(".*") => {
            qualified(path.trim_end_matches(".*"), tail)
        }
        path => qualified(path, tail),
    };
    if packaged(language) {
        return hits.add(catalog.named(id, &actual));
    }
    if language == Language::Python {
        return python_import(catalog, id, import, &actual, tail, hits, depth);
    }

    let target = match import.module.is_empty() && import.reexport {
        true => Some(id),
        false => script_module(catalog, id, &import.module),
    };
    match target {
        Some(target) if id == target && import.module.is_empty() => {
            hits.add(catalog.named(id, &actual))
        }
        Some(target) => exported(catalog, target, &actual, hits, depth + 1),
        None if import.module.starts_with('.') => {
            hits.gap(ResolutionGap::MissingDefinition);
            Ok(())
        }
        None => {
            hits.gap(ResolutionGap::ExternalDefinition);
            Ok(())
        }
    }
}
fn exported(
    catalog: &Catalog<'_>,
    id: usize,
    name: &str,
    hits: &mut Targets,
    depth: usize,
) -> Result<(), LocalError> {
    if depth > 64 {
        return Err(LocalError::LookupLimit);
    }
    if !hits.visited.insert((id, name.into())) {
        return Ok(());
    }
    let file = &catalog.files[id];
    let python = file.language == Language::Python;
    hits.spend(file.facts.imports.len() + 1)?;
    if name == "default" {
        hits.spend(file.facts.declarations.len())?;
        for d in file.facts.declarations.iter().filter(|d| d.default_export) {
            hits.ids.extend(catalog.owner(id, Some(d.ordinal))?);
        }
    }
    for n in catalog.named(id, name) {
        if python || catalog.defs[*n].fact.exported {
            hits.ids.insert(*n);
        }
    }
    for next in file
        .facts
        .imports
        .iter()
        .filter(|i| !i.type_only && (i.reexport || python))
    {
        follow(catalog, id, next, name, hits, depth)?;
    }
    hits.spend(0)
}

fn python_import(
    catalog: &Catalog<'_>,
    id: usize,
    import: &Import,
    actual: &str,
    tail: &str,
    hits: &mut Targets,
    depth: usize,
) -> Result<(), LocalError> {
    let submodule = format!(
        "{}.{}",
        import.module.trim_end_matches('.'),
        import.original
    );
    let children = match import.original.as_ref() != "*" && !tail.is_empty() {
        true => python_modules(catalog, id, &submodule),
        false => Default::default(),
    };
    let (modules, member) = match children.is_empty() {
        true => (python_modules(catalog, id, &import.module), actual),
        false => (children, tail),
    };
    if modules.len() > 1 || import.alias.as_ref() == "*" {
        hits.gap(ResolutionGap::Ambiguous);
    }
    match (modules.is_empty(), import.module.starts_with('.')) {
        (true, true) => hits.gap(ResolutionGap::MissingDefinition),
        (true, false) => hits.gap(ResolutionGap::ExternalDefinition),
        _ => {}
    }
    for target in modules {
        exported(catalog, target, member, hits, depth + 1)?;
    }
    Ok(())
}
fn python_modules(
    catalog: &Catalog<'_>,
    id: usize,
    path: &str,
) -> std::collections::BTreeSet<usize> {
    let rest = path.trim_start_matches('.');
    let depth = path.len() - rest.len();
    let base = directory(&catalog.files[id].path);
    let path = rest.replace('.', "/");
    let roots = match depth {
        0 => vec![String::new(), String::from("src")],
        _ => normalized(base, &"../".repeat(depth - 1))
            .into_iter()
            .collect(),
    };
    roots
        .iter()
        .filter_map(|root| normalized(root, &path))
        .flat_map(|stem| {
            [".py", "/__init__.py"]
                .into_iter()
                .filter_map(move |ext| catalog.paths.get(format!("{stem}{ext}").as_str()).copied())
        })
        .collect()
}
