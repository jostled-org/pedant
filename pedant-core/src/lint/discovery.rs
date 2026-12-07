//! Where a file's crate, workspace, and build script are, read from the
//! manifests around it.

use std::fs;
use std::path::{Component, Path, PathBuf};

use super::error::LintError;

struct ManifestPresence {
    workspace: bool,
    package: bool,
    workspace_pointer: Option<Box<str>>,
}

/// Walk ancestors of `start` looking for a Cargo workspace or package root.
///
/// An explicit `package.workspace` selects that workspace before an ancestor
/// can be considered. Otherwise, a directory containing a `Cargo.toml` with
/// `[workspace]` is preferred, with the nearest package as the fallback.
/// Returns an error when a manifest exists but cannot be read or when an
/// explicit workspace pointer cannot identify a workspace manifest.
pub fn discover_workspace_root(start: &Path) -> Result<Option<PathBuf>, LintError> {
    let start_dir = match (start.is_dir(), start.parent()) {
        (true, _) => start,
        (false, Some(parent)) => parent,
        (false, None) => return Ok(None),
    };

    let mut nearest_package: Option<PathBuf> = None;
    for dir in start_dir.ancestors() {
        let cargo_toml = dir.join("Cargo.toml");
        let presence = read_manifest_presence(&cargo_toml)?;
        match (
            presence.workspace,
            presence.package,
            nearest_package.is_some(),
            presence.workspace_pointer,
        ) {
            (true, _, _, _) => return Ok(Some(dir.to_path_buf())),
            (false, true, false, Some(pointer)) => {
                return pointed_workspace_root(dir, &pointer).map(Some);
            }
            (false, true, false, None) => nearest_package = Some(dir.to_path_buf()),
            _ => {}
        }
    }
    Ok(nearest_package)
}

/// Walk ancestors of `file` to the nearest directory holding a `Cargo.toml`.
///
/// That directory is the file's crate root: Cargo resolves a source file's
/// package by exactly this rule. Returns `None` for a file with no manifest
/// above it, which has no crate to belong to.
pub fn discover_crate_root(file: &Path) -> Option<&Path> {
    let mut dir = file.parent()?;
    loop {
        match dir.join("Cargo.toml").is_file() {
            true => return Some(dir),
            false => dir = dir.parent()?,
        }
    }
}

fn read_manifest_presence(cargo_toml: &Path) -> Result<ManifestPresence, LintError> {
    let contents = match fs::read_to_string(cargo_toml) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ManifestPresence {
                workspace: false,
                package: false,
                workspace_pointer: None,
            });
        }
        Err(error) => return Err(LintError::IoError(error)),
    };
    let table: toml::Table = contents.parse()?;
    let package = table.get("package").and_then(toml::Value::as_table);
    let workspace_pointer = match package.and_then(|package| package.get("workspace")) {
        Some(toml::Value::String(pointer)) => Some(Box::from(pointer.as_str())),
        Some(_) => {
            return Err(LintError::WorkspacePointerNotString {
                path: cargo_toml.to_path_buf(),
            });
        }
        None => None,
    };
    let workspace = contains_manifest_table(&table, "workspace");
    if let (true, true) = (workspace, workspace_pointer.is_some()) {
        return Err(LintError::WorkspacePointerWithLocalWorkspace {
            path: cargo_toml.to_path_buf(),
        });
    }
    Ok(ManifestPresence {
        workspace,
        package: package.is_some(),
        workspace_pointer,
    })
}

fn pointed_workspace_root(package_root: &Path, pointer: &str) -> Result<PathBuf, LintError> {
    let workspace_root = lexical_path(package_root.join(pointer));
    let manifest = workspace_root.join("Cargo.toml");
    let contents =
        fs::read_to_string(&manifest).map_err(|source| LintError::PointedWorkspaceRead {
            path: manifest.clone(),
            source,
        })?;
    let table =
        contents
            .parse::<toml::Table>()
            .map_err(|source| LintError::PointedWorkspaceParse {
                path: manifest.clone(),
                source,
            })?;
    match contains_manifest_table(&table, "workspace") {
        true => Ok(workspace_root),
        false => Err(LintError::PointedWorkspaceDeclarationMissing { path: manifest }),
    }
}

fn lexical_path(path: PathBuf) -> PathBuf {
    let rooted = path.has_root();
    path.components().fold(PathBuf::new(), |mut result, part| {
        match part {
            Component::ParentDir => resolve_parent(&mut result, rooted),
            Component::CurDir => {}
            _ => result.push(part.as_os_str()),
        }
        result
    })
}

fn resolve_parent(path: &mut PathBuf, rooted: bool) {
    match path.components().next_back() {
        Some(Component::Normal(_)) => {
            path.pop();
        }
        Some(Component::ParentDir) | None if !rooted => path.push(".."),
        _ => {}
    }
}

fn contains_manifest_table(table: &toml::Table, section_name: &str) -> bool {
    table
        .get(section_name)
        .and_then(toml::Value::as_table)
        .is_some()
}

/// Find the build script for a crate by reading `[package].build` from `Cargo.toml`.
///
/// Falls back to `build.rs` when `build` is not specified.
/// Returns `Ok(None)` when no `Cargo.toml` or build script exists on disk.
pub fn discover_build_script(crate_root: &Path) -> Result<Option<PathBuf>, LintError> {
    let cargo_toml_path = crate_root.join("Cargo.toml");
    let cargo_toml_contents = match fs::read_to_string(&cargo_toml_path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(LintError::IoError(e)),
    };
    let table: toml::Table = cargo_toml_contents.parse()?;

    let custom_path = table
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|pkg| pkg.get("build"))
        .and_then(toml::Value::as_str);

    let candidate = match custom_path {
        Some(build_path) => crate_root.join(build_path),
        None => crate_root.join("build.rs"),
    };

    Ok(candidate.is_file().then_some(candidate))
}
