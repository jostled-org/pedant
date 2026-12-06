//! Dependency-table reading: kinds, renames, activations, and in-root paths.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::resolution::path_normalization::lexically_inside;
use crate::resolution::rust::dependency::{CargoDependencyKind, DependencyActivation};
use crate::resolution::rust::error::RustProjectError;
use crate::resolution::rust::paths;
use crate::resolution::rust::toml_view::Scope;

/// Cargo accepts both spellings of each optional dependency table.
const TABLE_KEYS: &[(&[&str], CargoDependencyKind)] = &[
    (&["dependencies"], CargoDependencyKind::Normal),
    (
        &["dev-dependencies", "dev_dependencies"],
        CargoDependencyKind::Development,
    ),
    (
        &["build-dependencies", "build_dependencies"],
        CargoDependencyKind::Build,
    ),
];

/// Where `[target]` sits in a manifest.
const TARGET_PATH: &[&str] = &["target"];

/// What a manifest declares about one dependency, before project identities
/// exist to bind it to.
pub(super) struct DeclaredEdge {
    pub(super) name: Arc<str>,
    pub(super) package_name: Arc<str>,
    pub(super) kind: CargoDependencyKind,
    pub(super) activation: DependencyActivation,
    /// Canonical manifest of the in-root package this edge selects, if any.
    pub(super) manifest: Option<PathBuf>,
}

/// Where a manifest's dependency paths resolve from.
pub(super) struct EdgeContext<'a> {
    pub(super) root: &'a Path,
    pub(super) directory: &'a Path,
    /// The root manifest's `[workspace]`, for inherited dependencies.
    pub(super) workspace: Option<Scope<'a, 'a>>,
}

/// What one dependency entry states, each key type-checked once.
#[derive(Default)]
struct DependencySpec<'a> {
    package: Option<&'a str>,
    path: Option<&'a str>,
    optional: bool,
    inherits: bool,
}

/// Every dependency edge one manifest declares, ordered by kind then local name.
pub(super) fn declared_edges(
    context: &EdgeContext<'_>,
    manifest: Scope<'_, '_>,
) -> Result<Box<[DeclaredEdge]>, RustProjectError> {
    let mut edges = Vec::new();
    collect_tables(context, manifest, &DependencyActivation::Always, &mut edges)?;
    let targets = match manifest.table("target")? {
        Some(table) => Scope::new(manifest.manifest(), table, TARGET_PATH),
        None => return Ok(sorted(edges)),
    };
    for (key, value) in targets.entries() {
        let table = match value {
            toml::Value::Table(table) => table,
            other => return Err(targets.mismatch(key, other, "a table")),
        };
        let path = targets.child_path(key);
        let scope = Scope::new(manifest.manifest(), table, &path);
        let activation = DependencyActivation::Conditional(condition_text(key));
        collect_tables(context, scope, &activation, &mut edges)?;
    }
    Ok(sorted(edges))
}

fn sorted(mut edges: Vec<DeclaredEdge>) -> Box<[DeclaredEdge]> {
    edges.sort_by(|left, right| {
        (left.kind, left.name.as_ref()).cmp(&(right.kind, right.name.as_ref()))
    });
    edges.into_boxed_slice()
}

/// Normalize a `[target.<key>]` selector into a recorded predicate.
fn condition_text(key: &str) -> Arc<str> {
    match key.starts_with("cfg(") {
        true => Arc::from(key),
        false => Arc::from(format!("target = \"{key}\"").as_str()),
    }
}

/// Every edge of every dependency table `parent` declares.
fn collect_tables(
    context: &EdgeContext<'_>,
    parent: Scope<'_, '_>,
    activation: &DependencyActivation,
    edges: &mut Vec<DeclaredEdge>,
) -> Result<(), RustProjectError> {
    for (keys, kind) in TABLE_KEYS {
        let Some((spelling, table)) = parent.aliased_table(keys)? else {
            continue;
        };
        let path = parent.child_path(spelling);
        let dependencies = Scope::new(parent.manifest(), table, &path);
        for entry in dependencies.entries() {
            edges.push(build_edge(
                context,
                (dependencies, entry),
                *kind,
                activation,
            )?);
        }
    }
    Ok(())
}

fn build_edge(
    context: &EdgeContext<'_>,
    entry: (Scope<'_, '_>, (&str, &toml::Value)),
    kind: CargoDependencyKind,
    activation: &DependencyActivation,
) -> Result<DeclaredEdge, RustProjectError> {
    let (dependencies, (name, value)) = entry;
    let declared = entry_spec(dependencies, (name, value))?;
    let inherited = match declared.inherits {
        true => workspace_spec(context, (dependencies.manifest(), name))?,
        false => DependencySpec::default(),
    };
    let package_name = match declared.package.or(inherited.package) {
        Some(package) => Arc::from(package),
        None => Arc::from(name),
    };
    Ok(DeclaredEdge {
        name: Arc::from(name),
        package_name,
        kind,
        activation: combine(activation, optional_feature(declared.optional, name)),
        manifest: resolve_manifest(context, (declared.path, inherited.path))?,
    })
}

/// One dependency entry of `table`: a version string, or a table of keys.
fn entry_spec<'a>(
    table: Scope<'a, '_>,
    entry: (&'a str, &'a toml::Value),
) -> Result<DependencySpec<'a>, RustProjectError> {
    let (name, value) = entry;
    let keys = match value {
        toml::Value::String(_) => return Ok(DependencySpec::default()),
        toml::Value::Table(keys) => keys,
        other => return Err(table.mismatch(name, other, "a version string or a table")),
    };
    let path = table.child_path(name);
    spec_keys(Scope::new(table.manifest(), keys, &path))
}

/// The keys of one dependency table this loader reads, each type-checked.
///
/// `version` is read for its type alone; `optional` defaults to off; and
/// `workspace` may only be `true`, which Cargo requires of an inheritance.
fn spec_keys<'a>(spec: Scope<'a, '_>) -> Result<DependencySpec<'a>, RustProjectError> {
    spec.string("version")?;
    let inherits = match spec.entry("workspace") {
        None => false,
        Some(toml::Value::Boolean(true)) => true,
        Some(value) => return Err(spec.mismatch("workspace", value, "`true`")),
    };
    Ok(DependencySpec {
        package: spec.string("package")?,
        path: spec.string("path")?,
        optional: matches!(spec.flag("optional")?, Some(true)),
        inherits,
    })
}

/// The `[workspace.dependencies]` entry an inheriting edge points at.
///
/// An inheritance the workspace does not answer is refused, as Cargo refuses
/// it: reading it as a dependency with no path would make an in-repository
/// package external.
fn workspace_spec<'a>(
    context: &EdgeContext<'a>,
    inheriting: (&str, &str),
) -> Result<DependencySpec<'a>, RustProjectError> {
    let (manifest, name) = inheriting;
    let declared = match context.workspace {
        Some(workspace) => workspace
            .table("dependencies")?
            .map(|table| (workspace, table)),
        None => None,
    };
    let entry = declared.and_then(|(workspace, table)| {
        table
            .get_key_value(name)
            .map(|(key, value)| (workspace, table, key.as_str(), value))
    });
    match entry {
        Some((workspace, table, key, value)) => {
            let path = workspace.child_path("dependencies");
            entry_spec(Scope::new(workspace.manifest(), table, &path), (key, value))
        }
        None => Err(RustProjectError::ManifestParse {
            path: Box::from(manifest),
            message: format!(
                "dependency `{name}` inherits from `workspace.dependencies`, which does not declare it"
            )
            .into_boxed_str(),
        }),
    }
}

/// An optional dependency activates through its implicit Cargo feature.
fn optional_feature(optional: bool, name: &str) -> Option<Arc<str>> {
    optional.then(|| Arc::from(format!("feature = \"{name}\"").as_str()))
}

/// Conjoin the table's predicate with the dependency's own predicate.
fn combine(base: &DependencyActivation, feature: Option<Arc<str>>) -> DependencyActivation {
    match (base, feature) {
        (DependencyActivation::Always, None) => DependencyActivation::Always,
        (DependencyActivation::Always, Some(feature)) => DependencyActivation::Conditional(feature),
        (DependencyActivation::Conditional(condition), None) => {
            DependencyActivation::Conditional(Arc::clone(condition))
        }
        (DependencyActivation::Conditional(condition), Some(feature)) => {
            DependencyActivation::Conditional(Arc::from(
                format!("all({condition}, {feature})").as_str(),
            ))
        }
    }
}

/// A declared path resolves from the manifest's directory; an inherited path
/// resolves from the workspace root that declared it.
///
/// A path spelled outside the root is external before anything there is
/// resolved, so a fault outside the repository cannot fail the load. A path
/// spelled inside that a link carries outside is external too, once resolved.
fn resolve_manifest(
    context: &EdgeContext<'_>,
    paths: (Option<&str>, Option<&str>),
) -> Result<Option<PathBuf>, RustProjectError> {
    let (declared, inherited) = paths;
    let declared = declared.map(|path| context.directory.join(path));
    let workspace_path = inherited.map(|path| context.root.join(path));
    let directory = match declared.or(workspace_path) {
        Some(directory) if lexically_inside(context.root, &directory) => directory,
        Some(_) | None => return Ok(None),
    };
    let manifest = paths::canonical_manifest(&directory)?;
    Ok(manifest.filter(|manifest| paths::contains(context.root, manifest)))
}
