//! Package fields, including the values a workspace may supply.
//!
//! Every field is read through [`Scope`], so a value of the wrong TOML type is
//! refused rather than read as an absent key: `edition = 2021` must not
//! compile a package as Rust 2015, and `version = 1` must not report a package
//! that declares no version.

use std::sync::Arc;

use crate::resolution::rust::edition::CargoEdition;
use crate::resolution::rust::error::RustProjectError;
use crate::resolution::rust::toml_view::{Field, Scope};
use crate::resolution::rust::version::CargoPackageVersion;

/// The package fields the project view exposes.
pub(super) struct PackageFacts {
    pub(super) name: Arc<str>,
    pub(super) version: CargoPackageVersion,
    pub(super) rust_version: Option<Arc<str>>,
    pub(super) edition: CargoEdition,
}

/// What a package may inherit, and from which manifest.
pub(super) struct WorkspaceSource<'a> {
    /// `[workspace.package]`, when the workspace declares one.
    pub(super) package: Option<Scope<'a, 'a>>,
    pub(super) manifest_path: &'a str,
}

/// Read one package's name, validated version, edition, and optional MSRV.
pub(super) fn package_facts(
    package: Scope<'_, '_>,
    workspace: &WorkspaceSource<'_>,
) -> Result<PackageFacts, RustProjectError> {
    Ok(PackageFacts {
        name: Arc::from(resolve_name(package)?),
        version: resolve_version(package, workspace)?,
        rust_version: resolve_rust_version(package, workspace)?,
        edition: resolve_edition(package, workspace)?,
    })
}

/// Cargo requires a stated package name; no workspace supplies one.
fn resolve_name<'a>(package: Scope<'a, '_>) -> Result<&'a str, RustProjectError> {
    package
        .string("name")?
        .ok_or_else(|| RustProjectError::ManifestParse {
            path: Box::from(package.manifest()),
            message: Box::from("[package] declares no name"),
        })
}

fn resolve_edition(
    package: Scope<'_, '_>,
    workspace: &WorkspaceSource<'_>,
) -> Result<CargoEdition, RustProjectError> {
    match package.field("edition")? {
        Field::Stated(text) => parse_edition(text, package.manifest()),
        Field::Absent => Ok(CargoEdition::default()),
        Field::Inherited => workspace_edition(package.manifest(), workspace),
    }
}

fn workspace_edition(
    manifest_path: &str,
    workspace: &WorkspaceSource<'_>,
) -> Result<CargoEdition, RustProjectError> {
    match workspace_value(workspace, "edition")? {
        Some(text) => parse_edition(text, manifest_path),
        None => Err(RustProjectError::MissingWorkspacePackageEdition {
            path: Box::from(manifest_path),
            workspace: Box::from(workspace.manifest_path),
        }),
    }
}

fn parse_edition(text: &str, manifest_path: &str) -> Result<CargoEdition, RustProjectError> {
    CargoEdition::parse(text).ok_or_else(|| RustProjectError::InvalidPackageEdition {
        path: Box::from(manifest_path),
        edition: Box::from(text),
    })
}

fn resolve_version(
    package: Scope<'_, '_>,
    workspace: &WorkspaceSource<'_>,
) -> Result<CargoPackageVersion, RustProjectError> {
    match package.field("version")? {
        Field::Stated(text) => parse_version(text, package.manifest()),
        Field::Absent => Err(RustProjectError::MissingPackageVersion {
            path: Box::from(package.manifest()),
        }),
        Field::Inherited => workspace_version(package.manifest(), workspace),
    }
}

fn workspace_version(
    manifest_path: &str,
    workspace: &WorkspaceSource<'_>,
) -> Result<CargoPackageVersion, RustProjectError> {
    match workspace_value(workspace, "version")? {
        Some(text) => parse_version(text, manifest_path),
        None => Err(RustProjectError::MissingWorkspacePackageVersion {
            path: Box::from(manifest_path),
            workspace: Box::from(workspace.manifest_path),
        }),
    }
}

fn parse_version(text: &str, manifest_path: &str) -> Result<CargoPackageVersion, RustProjectError> {
    CargoPackageVersion::parse(text).map_err(|source| RustProjectError::InvalidPackageVersion {
        path: Box::from(manifest_path),
        version: Box::from(text),
        source,
    })
}

/// The MSRV is optional, so an absent key, or an inheritance the workspace
/// does not answer, is no MSRV.
fn resolve_rust_version(
    package: Scope<'_, '_>,
    workspace: &WorkspaceSource<'_>,
) -> Result<Option<Arc<str>>, RustProjectError> {
    let text = match package.field("rust-version")? {
        Field::Stated(text) => Some(text),
        Field::Absent => None,
        Field::Inherited => workspace_value(workspace, "rust-version")?,
    };
    Ok(text.map(Arc::from))
}

/// The string `[workspace.package]` states for one key: `None` when the
/// workspace has no such table or the table has no such key.
fn workspace_value<'a>(
    workspace: &WorkspaceSource<'a>,
    key: &str,
) -> Result<Option<&'a str>, RustProjectError> {
    match workspace.package {
        Some(table) => table.string(key),
        None => Ok(None),
    }
}
