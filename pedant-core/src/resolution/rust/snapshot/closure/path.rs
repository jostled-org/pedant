//! Filesystem candidates and lookup directories for module declarations.

use std::ffi::OsStr;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::resolution::path_normalization::lexically_inside;

use super::super::error::{ClosureSite, SourceClosureFailure, SourceClosureFailureKind};
use super::super::failure::failure;
use super::super::store::SourceStore;
use super::walk::ChildContext;

/// One source a `mod` item may select, and whether a `#[path]` override
/// names it. The two resolve their own children from different directories.
pub(super) struct ModuleCandidate {
    pub(super) path: PathBuf,
    pub(super) declared: bool,
}

impl ModuleCandidate {
    fn declared(path: PathBuf) -> Self {
        Self {
            path,
            declared: true,
        }
    }

    fn standard(path: PathBuf) -> Self {
        Self {
            path,
            declared: false,
        }
    }
}

/// Every directory an inline module's own `mod` items resolve from.
///
/// When a `cfg_attr` applies every override, a build where no predicate
/// holds uses the standard directory, so it joins the declared ones.
pub(super) fn inline_directories(
    store: &SourceStore,
    context: &ChildContext<'_>,
    site: &ClosureSite,
) -> Result<Box<[PathBuf]>, SourceClosureFailure> {
    let declaration = context.declaration;
    let standard = context
        .frame
        .directory
        .join(module_file_name(&declaration.name));
    match (
        &*declaration.declared_paths,
        declaration.paths_are_conditional,
    ) {
        ([], _) => Ok(Box::from([standard])),
        ([first, ..], false) => {
            let fallback = context.frame.declared_directory.join(&**first);
            shipped_or(store, site, declared_directories(context), fallback)
        }
        (_, true) => {
            let shipped = declared_directories(context).chain(std::iter::once(standard.clone()));
            shipped_or(store, site, shipped, standard)
        }
    }
}

/// The directory each override names.
fn declared_directories<'a>(context: &'a ChildContext<'_>) -> impl Iterator<Item = PathBuf> + 'a {
    context
        .declaration
        .declared_paths
        .iter()
        .map(|path| context.frame.declared_directory.join(&**path))
}

/// The directories among `directories` this package actually ships, or
/// `fallback` when it ships none.
fn shipped_or(
    store: &SourceStore,
    site: &ClosureSite,
    directories: impl Iterator<Item = PathBuf>,
    fallback: PathBuf,
) -> Result<Box<[PathBuf]>, SourceClosureFailure> {
    let mut shipped = Vec::new();
    for directory in directories {
        if store
            .candidate(&directory, site, Metadata::is_dir)?
            .is_some()
        {
            shipped.push(directory);
        }
    }
    if shipped.is_empty() {
        shipped.push(fallback);
    }
    Ok(shipped.into_boxed_slice())
}

/// Every source a `mod` item may select.
///
/// No override: the standard lookup. One bare `#[path]`: that file. Several
/// overrides, any bare: each one this package ships. Overrides that a
/// `cfg_attr` applies, every one: each one this package ships, and the
/// standard file too when it exists, because a build where no predicate holds
/// takes the standard lookup.
pub(super) fn candidate_paths(
    store: &SourceStore,
    context: &ChildContext<'_>,
    site: &ClosureSite,
) -> Result<Box<[ModuleCandidate]>, SourceClosureFailure> {
    let declaration = context.declaration;
    match (
        &*declaration.declared_paths,
        declaration.paths_are_conditional,
    ) {
        ([], _) => standard_candidate(store, context, site)
            .map(|path| Box::from([ModuleCandidate::standard(path)])),
        ([declared], false) => declared_candidate(store, context, (site, declared))
            .map(|path| Box::from([ModuleCandidate::declared(path)])),
        (alternatives, false) => {
            let reachable = reachable_alternatives(store, context, (site, alternatives))?;
            some_candidate(store, context, (site, alternatives), reachable)
        }
        (alternatives, true) => {
            let mut reachable = reachable_alternatives(store, context, (site, alternatives))?;
            reachable.extend(
                present_standard_candidate(store, context, site)?.map(ModuleCandidate::standard),
            );
            some_candidate(store, context, (site, alternatives), reachable)
        }
    }
}

fn declared_candidate(
    store: &SourceStore,
    context: &ChildContext<'_>,
    request: (&ClosureSite, &str),
) -> Result<PathBuf, SourceClosureFailure> {
    let (site, declared) = request;
    let candidate = context.frame.declared_directory.join(declared);
    store
        .candidate(&candidate, site, Metadata::is_file)?
        .ok_or_else(|| missing(store, site, &candidate))
}

/// Every declared alternative this package can reach within its root.
fn reachable_alternatives(
    store: &SourceStore,
    context: &ChildContext<'_>,
    request: (&ClosureSite, &[Arc<str>]),
) -> Result<Vec<ModuleCandidate>, SourceClosureFailure> {
    let (site, alternatives) = request;
    let mut reachable: Vec<ModuleCandidate> = Vec::new();
    for declared in alternatives {
        let candidate = context.frame.declared_directory.join(&**declared);
        if let Some(path) = reachable_alternative(store, &candidate, site)? {
            reachable.push(ModuleCandidate::declared(path));
        }
    }
    Ok(reachable)
}

/// The candidates found, or the refusal when there are none.
///
/// The failure names the first declared alternative, and it is read out of the
/// same slice rather than indexed into it: a caller's match arm currently
/// guarantees one or more, and nothing in this body says so. An empty list
/// states no alternative to name, so the refusal names the directory they would
/// all have been looked up in.
fn some_candidate(
    store: &SourceStore,
    context: &ChildContext<'_>,
    request: (&ClosureSite, &[Arc<str>]),
    found: Vec<ModuleCandidate>,
) -> Result<Box<[ModuleCandidate]>, SourceClosureFailure> {
    let (site, alternatives) = request;
    match (found.is_empty(), alternatives.first()) {
        (false, _) => Ok(found.into_boxed_slice()),
        (true, Some(first)) => Err(missing(
            store,
            site,
            &context.frame.declared_directory.join(&**first),
        )),
        (true, None) => Err(missing(store, site, &context.frame.declared_directory)),
    }
}

/// Whether one declared alternative is a source this package ships inside its
/// own root.
///
/// Absence and refusal are different answers, and only one of them belongs to
/// this set. An alternative the package does not ship is absence: `#[path]`
/// alternatives are conditional, and the one a build selects is the one that
/// exists. An alternative it does ship that resolves outside the repository
/// root is a refusal, reported here exactly as the single-alternative form
/// reports it — dropping it instead would leave the caller reading a set it
/// takes for complete, with a link that escaped the root silently missing
/// from it.
///
/// An alternative spelled outside the root is absence too. Cargo packages may
/// retain a workspace-only `cfg_attr` path beside the path their archive ships.
/// A vendor tree can make that sibling happen to exist, but existence beside
/// the package does not make it package source.
fn reachable_alternative(
    store: &SourceStore,
    candidate: &Path,
    site: &ClosureSite,
) -> Result<Option<PathBuf>, SourceClosureFailure> {
    match lexically_inside(store.root(), candidate) {
        false => Ok(None),
        true => store.candidate(candidate, site, Metadata::is_file),
    }
}

/// The standard `name.rs` or `name/mod.rs` file, which must exist.
fn standard_candidate(
    store: &SourceStore,
    context: &ChildContext<'_>,
    site: &ClosureSite,
) -> Result<PathBuf, SourceClosureFailure> {
    match present_standard_candidate(store, context, site)? {
        Some(path) => Ok(path),
        None => Err(missing(store, site, &standard_flat_path(context))),
    }
}

/// The standard `name.rs` or `name/mod.rs` file, when exactly one exists.
/// Both existing is a refusal, as the compiler refuses it.
fn present_standard_candidate(
    store: &SourceStore,
    context: &ChildContext<'_>,
    site: &ClosureSite,
) -> Result<Option<PathBuf>, SourceClosureFailure> {
    let flat = standard_flat_path(context);
    let nested = context
        .frame
        .directory
        .join(module_file_name(&context.declaration.name))
        .join("mod.rs");
    match (
        store.candidate(&flat, site, Metadata::is_file)?,
        store.candidate(&nested, site, Metadata::is_file)?,
    ) {
        (Some(_), Some(_)) => Err(ambiguous(store, site, &flat)),
        (candidate, None) | (None, candidate) => Ok(candidate),
    }
}

/// The standard `name.rs` path, which a refusal names.
fn standard_flat_path(context: &ChildContext<'_>) -> PathBuf {
    let name = module_file_name(&context.declaration.name);
    context.frame.directory.join(format!("{name}.rs"))
}

fn missing(store: &SourceStore, site: &ClosureSite, attempted: &Path) -> SourceClosureFailure {
    failure(
        SourceClosureFailureKind::MissingModule,
        (site, store.relative_of(attempted)),
        format!("{site}: no source exists for the declared module"),
    )
}

fn ambiguous(store: &SourceStore, site: &ClosureSite, attempted: &Path) -> SourceClosureFailure {
    failure(
        SourceClosureFailureKind::AmbiguousModule,
        (site, store.relative_of(attempted)),
        format!("{site}: both name.rs and name/mod.rs exist"),
    )
}

/// The directory a source file lives in.
pub(super) fn file_directory(file: &Path) -> PathBuf {
    file.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// The directory a module's external children are looked up in.
///
/// `declared` is the caller's [`file_directory`] result for the same file. Crate
/// roots and `mod.rs` files resolve children from that directory.
pub(super) fn child_directory(file: &Path, declared: &Arc<Path>, crate_root: bool) -> Arc<Path> {
    match crate_root {
        true => Arc::clone(declared),
        false => nested_directory(file, declared),
    }
}

/// The directory a non-root module's own external children resolve from.
fn nested_directory(file: &Path, declared: &Arc<Path>) -> Arc<Path> {
    let stem = file.file_stem().and_then(OsStr::to_str).unwrap_or_default();
    match stem == "mod" {
        true => Arc::clone(declared),
        false => Arc::from(declared.join(stem)),
    }
}

/// The directory an external module's own external children resolve from.
///
/// A file a `#[path]` override names resolves its children beside itself; a
/// standard file resolves them as any non-root module does.
pub(super) fn external_child_directory(
    file: &Path,
    from_declared_path: bool,
    declared: &Arc<Path>,
) -> Arc<Path> {
    match from_declared_path {
        true => Arc::clone(declared),
        false => child_directory(file, declared, false),
    }
}

/// Strip the raw-identifier prefix that is syntax rather than a file name.
fn module_file_name(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}
