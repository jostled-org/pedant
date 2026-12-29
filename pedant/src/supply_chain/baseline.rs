use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pedant_types::AttestationContent;
use semver::Version;

use super::attestation::CrateAttestation;
use super::dir::{entry_file_type, optional_metadata, read_dir_sorted};
use super::error::{SupplyChainError, path_text, write_error};

/// The only ecosystem this baseline store covers; also the first path segment.
pub(super) const ECOSYSTEM: &str = "cargo";

/// Baselines live at `<root>/cargo/<name>/<version>.json`.
pub(super) fn baseline_file_path(baseline_root: &Path, name: &str, version: &str) -> PathBuf {
    baseline_root
        .join(ECOSYSTEM)
        .join(name)
        .join(format!("{version}.json"))
}

pub(super) fn load_baseline(path: &Path) -> Result<Option<AttestationContent>, SupplyChainError> {
    match optional_metadata(path)? {
        None => return Ok(None),
        Some(entry) if !entry.is_file() => return Err(SupplyChainError::NotFile(path_text(path))),
        Some(_) => (),
    }
    let raw = fs::read_to_string(path).map_err(|source| SupplyChainError::ReadFile {
        path: path_text(path),
        source,
    })?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|source| SupplyChainError::BaselineParse {
            path: path_text(path),
            source,
        })
}

pub(super) fn write_baseline_file(
    baseline_root: &Path,
    attestation: &CrateAttestation,
) -> Result<(), SupplyChainError> {
    let path = baseline_file_path(baseline_root, &attestation.name, &attestation.version);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(write_error(parent))?;
    }
    let json = serde_json::to_vec_pretty(&attestation.content).map_err(|source| {
        SupplyChainError::BaselineSerialize {
            path: path_text(&path),
            source,
        }
    })?;
    fs::write(&path, json).map_err(write_error(&path))
}

/// Drop baselines for crates that left the tree, and versions that moved on.
pub(super) fn prune_stale_baselines(
    baseline_root: &Path,
    attestations: &[CrateAttestation],
) -> Result<(), SupplyChainError> {
    let cargo_root = baseline_root.join(ECOSYSTEM);
    if !cargo_root.is_dir() {
        return Ok(());
    }

    // A crate may resolve to several versions at once (a diamond dependency on
    // incompatible semver), so each name maps to the set of its current
    // versions. Keying on name alone would drop every version but one.
    let mut current_versions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for attestation in attestations {
        current_versions
            .entry(attestation.name.as_ref())
            .or_default()
            .insert(attestation.version.as_ref());
    }

    for crate_entry in read_dir_sorted(&cargo_root)? {
        if !entry_file_type(&crate_entry, &cargo_root)?.is_dir() {
            continue;
        }
        prune_crate_dir(&crate_entry.path(), &current_versions)?;
    }

    Ok(())
}

fn prune_crate_dir(
    crate_dir: &Path,
    current_versions: &BTreeMap<&str, BTreeSet<&str>>,
) -> Result<(), SupplyChainError> {
    // A directory whose name is not UTF-8 names no crate in the tree.
    let current = crate_dir
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|crate_name| current_versions.get(crate_name));
    let Some(current) = current else {
        return remove_dir_all(crate_dir);
    };

    for version_entry in read_dir_sorted(crate_dir)? {
        let version_path = version_entry.path();
        match stale_baseline_version(&version_path, current) {
            true => remove_file(&version_path)?,
            false => continue,
        }
    }

    match read_dir_sorted(crate_dir)?.is_empty() {
        true => remove_dir(crate_dir),
        false => Ok(()),
    }
}

/// A `<version>.json` file is stale when it names a version we no longer use.
fn stale_baseline_version(version_path: &Path, current: &BTreeSet<&str>) -> bool {
    if version_path.extension() != Some(OsStr::new("json")) {
        return false;
    }
    match utf8_file_stem(version_path) {
        Some(version) => !current.contains(version),
        None => true,
    }
}

fn remove_dir_all(path: &Path) -> Result<(), SupplyChainError> {
    fs::remove_dir_all(path).map_err(delete_error(path))
}

fn remove_dir(path: &Path) -> Result<(), SupplyChainError> {
    fs::remove_dir(path).map_err(delete_error(path))
}

fn remove_file(path: &Path) -> Result<(), SupplyChainError> {
    fs::remove_file(path).map_err(delete_error(path))
}

fn delete_error(path: &Path) -> impl Fn(std::io::Error) -> SupplyChainError {
    let path = path_text(path);
    move |source| SupplyChainError::DeletePath {
        path: path.clone(),
        source,
    }
}

/// A baseline an upgraded dependency is compared against.
pub(super) struct PriorBaseline {
    /// The version the baseline's file stem names.
    pub(super) version: Version,
    /// The baseline file.
    pub(super) path: PathBuf,
}

/// The newest baseline strictly older than `current_version`, if any.
///
/// Only a file whose stem parses as SemVer is a candidate, so every candidate
/// orders by version alone. Any other `.json` file in the directory names no
/// version this store wrote and never enters the comparison.
pub(super) fn best_prior_baseline(
    baseline_dir: &Path,
    current_version: &str,
) -> Result<Option<PriorBaseline>, SupplyChainError> {
    if optional_metadata(baseline_dir)?.is_none() {
        return Ok(None);
    }

    let current =
        Version::parse(current_version).map_err(|source| SupplyChainError::CrateVersion {
            version: Box::from(current_version),
            source,
        })?;
    Ok(baseline_candidates(baseline_dir)?
        .into_iter()
        .filter(|candidate| candidate.version < current)
        .max_by(|left, right| left.version.cmp(&right.version)))
}

/// Every `<version>.json` file whose stem parses as SemVer.
fn baseline_candidates(baseline_dir: &Path) -> Result<Vec<PriorBaseline>, SupplyChainError> {
    let candidates = read_dir_sorted(baseline_dir)?
        .into_iter()
        .filter_map(|entry| semver_baseline(entry.path()))
        .collect();
    Ok(candidates)
}

/// The baseline at `path`, when it is a `.json` file with a SemVer stem.
fn semver_baseline(path: PathBuf) -> Option<PriorBaseline> {
    if path.extension() != Some(OsStr::new("json")) {
        return None;
    }
    let version = match Version::parse(utf8_file_stem(&path)?) {
        Ok(version) => version,
        Err(_) => return None,
    };
    Some(PriorBaseline { version, path })
}

/// A path's file stem, when it is UTF-8. A stem that is not names no version
/// this store wrote.
fn utf8_file_stem(path: &Path) -> Option<&str> {
    path.file_stem().and_then(OsStr::to_str)
}
