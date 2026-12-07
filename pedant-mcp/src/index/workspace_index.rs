use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use pedant_core::gate::GateVerdict;
use pedant_core::project::{CargoMetadata, FileShape, ProjectContext, check_project};
use pedant_core::{AnalysisResult, Config, SemanticContext, Violation};
use pedant_types::{AnalysisTier, CapabilityProfile};

use super::config::{self, WorkspaceConfig};
use super::crate_index::{self, CrateIndex, recompute_aggregates};
use super::error::{IndexError, Unreadable};
use super::reindex::{Reread, drop_at_or_below};
use super::watch_plan::{self, WatchPlan};
use super::workspace;

/// Cached analysis results for every crate in a Cargo workspace.
pub struct WorkspaceIndex {
    crates: BTreeMap<Box<str>, CrateIndex>,
    config: WorkspaceConfig,
    workspace_root: Box<Path>,
    project_violations: Box<[Violation]>,
    semantic_root: Option<Box<Path>>,
    semantic_available: bool,
    degraded_files: BTreeMap<Box<str>, Box<str>>,
}

impl WorkspaceIndex {
    /// Discover workspace members, analyze all source files, and cache the results.
    ///
    /// The workspace's `.pedant.toml` is loaded once here, so per-file analysis
    /// honors the project's configured checks and path overrides, and the
    /// project-level structural checks run against the full source tree.
    ///
    /// Handles both multi-crate workspaces and single-crate projects.
    pub fn build(
        workspace_root: &Path,
        semantic: Option<SemanticContext>,
    ) -> Result<Self, IndexError> {
        let config = config::load_workspace_config(workspace_root);
        let mut crates = BTreeMap::new();
        let mut degraded_files = BTreeMap::new();

        for member in workspace::workspace_members(workspace_root)? {
            let (crate_idx, unreadable) =
                crate_index::build_crate_index(member.layout, &config, semantic.as_ref())?;
            crates.insert(member.name, crate_idx);
            degraded_files.extend(unreadable.into_iter().map(degraded_entry));
        }

        let project_violations = compute_project_violations(&crates, workspace_root, config.base());

        let semantic_available = semantic.is_some();
        Ok(Self {
            crates,
            config,
            workspace_root: workspace_root.to_path_buf().into_boxed_path(),
            project_violations,
            semantic_root: semantic_available
                .then(|| workspace_root.to_path_buf().into_boxed_path()),
            semantic_available,
            degraded_files,
        })
    }

    /// Yield every indexed crate name in sorted order.
    pub fn crate_names(&self) -> impl Iterator<Item = &str> {
        self.crates.keys().map(AsRef::as_ref)
    }

    /// Aggregated capability profile across all files in a crate.
    pub fn crate_profile(&self, name: &str) -> Option<&CapabilityProfile> {
        self.crates.get(name).map(|c| &c.profile)
    }

    /// Gate verdicts computed from the crate's aggregated profile.
    pub fn crate_verdicts(&self, name: &str) -> Option<&[GateVerdict]> {
        self.crates.get(name).map(|c| c.gate_verdicts.as_ref())
    }

    /// Workspace-scoped violations from the project-level structural checks.
    ///
    /// These examine the whole source tree (module layout, feature boundaries)
    /// rather than a single file, so they attach to the workspace, not a crate.
    pub fn project_violations(&self) -> &[Violation] {
        &self.project_violations
    }

    /// Look up a file's cached analysis result across all crates.
    pub fn file_result(&self, path: &str) -> Option<&AnalysisResult> {
        self.crates.values().find_map(|c| c.files.get(path))
    }

    /// Iterate over every file result in a crate, keyed by path.
    pub fn crate_files(&self, name: &str) -> Option<impl Iterator<Item = (&str, &AnalysisResult)>> {
        self.crates
            .get(name)
            .map(|c| c.files.iter().map(|(k, v)| (k.as_ref(), v)))
    }

    /// Yield every crate with its aggregated capability profile.
    pub fn all_profiles(&self) -> impl Iterator<Item = (&str, &CapabilityProfile)> {
        self.crates.iter().map(|(k, v)| (k.as_ref(), &v.profile))
    }

    /// Aggregate data flow facts across all files in a crate.
    pub fn crate_data_flows(
        &self,
        name: &str,
    ) -> Option<impl Iterator<Item = &pedant_core::ir::DataFlowFact>> {
        self.crates
            .get(name)
            .map(|c| c.files.values().flat_map(|r| r.data_flows.iter()))
    }

    /// Analysis tier based on whether semantic context was loaded and data flows detected.
    pub fn crate_tier(&self, name: &str) -> AnalysisTier {
        let has_flows = self
            .crates
            .get(name)
            .is_some_and(|c| c.files.values().any(|r| !r.data_flows.is_empty()));
        workspace::crate_tier(has_flows, self.semantic_available)
    }

    /// Yield every crate with its gate verdicts.
    pub fn all_verdicts(&self) -> impl Iterator<Item = (&str, &[GateVerdict])> {
        self.crates
            .iter()
            .map(|(k, v)| (k.as_ref(), v.gate_verdicts.as_ref()))
    }

    /// Re-analyze each of `paths`, then recompute each changed crate's
    /// profile and the project-level checks once.
    ///
    /// The owning crate and each file's role come from the same layout rules
    /// startup indexing reads, so a reindex of an unchanged file states the
    /// startup answer again. A path no crate holds, a file a path override
    /// keeps out, and a path gone by the time it is read are dropped, with
    /// everything below them: each is gone, not unreadable. The semantic
    /// workspace is loaded at most once, and only when a file needs it.
    ///
    /// Each path that could not be read or analyzed is given back with why,
    /// and keeps its last good result.
    pub fn reindex_files<'p>(&mut self, paths: &'p [PathBuf]) -> Vec<(&'p Path, IndexError)> {
        let mut semantic = None;
        let mut changed = BTreeSet::new();
        let mut failures = Vec::new();
        for path in paths {
            let load = || load_semantic_for_reindex(self.semantic_root.as_deref());
            let read = Reread {
                config: &self.config,
                path,
                load,
            };
            match read.apply(&mut self.crates, &mut self.degraded_files, &mut semantic) {
                Ok(names) => changed.extend(names),
                Err(error) => failures.push((path.as_path(), error)),
            }
        }
        if let Some(violations) = recompute_changed(
            &mut self.crates,
            &self.config,
            &self.workspace_root,
            &changed,
        ) {
            self.project_violations = violations;
        }
        failures
    }

    /// Drop the cached result of `path`, and of every file below it, and
    /// recompute each owning crate's profile.
    ///
    /// `path` is a file that is gone, or a directory that left the tree with
    /// everything in it: a move out of the tree reports the directory alone,
    /// never the files inside it. A path no crate holds changes nothing beyond
    /// clearing degraded marks.
    pub fn remove_file(&mut self, path: &Path) {
        let changed = drop_at_or_below(&mut self.crates, &mut self.degraded_files, path);
        if let Some(violations) = recompute_changed(
            &mut self.crates,
            &self.config,
            &self.workspace_root,
            &changed,
        ) {
            self.project_violations = violations;
        }
    }

    /// Whether `path` is marked degraded: it could not be read or analyzed
    /// when it was last tried.
    pub fn is_degraded(&self, path: &Path) -> bool {
        self.degraded_files
            .contains_key(path.to_string_lossy().as_ref())
    }

    /// Withdraw the degraded mark of `path` alone: it was read again. A mark
    /// below it stays, since each path below is read on its own.
    pub fn clear_degraded(&mut self, path: &Path) {
        self.degraded_files.remove(path.to_string_lossy().as_ref());
    }

    /// Record that a path could not be read and what it holds may be missing
    /// or stale: a file that failed to reindex, or a directory a walk could
    /// not enter.
    pub fn mark_file_degraded(&mut self, path: &Path, error: &IndexError) {
        self.degraded_files.insert(
            path.to_string_lossy().into(),
            error.to_string().into_boxed_str(),
        );
    }

    /// Degraded paths inside a crate's package, with why each is degraded.
    pub fn crate_degraded_files(&self, name: &str) -> Option<impl Iterator<Item = (&str, &str)>> {
        let layout = &self.crates.get(name)?.layout;
        Some(
            self.degraded_files
                .iter()
                .filter(move |(path, _)| layout.holds(Path::new(path.as_ref())))
                .map(|(path, error)| (path.as_ref(), error.as_ref())),
        )
    }

    /// The registrations a watcher needs to see every change to an indexed
    /// file. See [`WatchTarget`](super::WatchTarget) for what each one covers.
    ///
    /// The plan covers what `scope` names: see [`PlanScope`].
    pub fn watch_plan(&self, scope: PlanScope<'_>) -> WatchPlan {
        let layouts = self.crates.values().map(|crate_index| &crate_index.layout);
        match scope {
            PlanScope::Workspace => watch_plan::plan(layouts, &self.workspace_root),
            PlanScope::NewDirectory(directory) => {
                watch_plan::plan_new_directory(layouts, directory)
            }
            PlanScope::NewFiles(files) => watch_plan::plan_new_files(layouts, files),
        }
    }
}

/// One unreadable path as a degraded entry: the path, and why.
fn degraded_entry(unreadable: Unreadable) -> (Box<str>, Box<str>) {
    (
        unreadable.path.to_string_lossy().into(),
        unreadable.error.to_string().into_boxed_str(),
    )
}

/// Replace every cached result in `index` with a fresh analysis of the tree
/// on disk.
///
/// Recovery from a poisoned lock calls this: whatever a panicking update left
/// behind is dropped rather than trusted. Semantic context is loaded again when
/// the index was built with it. On failure the index is left as it was.
pub(super) fn rebuild(index: &mut WorkspaceIndex) -> Result<(), IndexError> {
    let semantic = load_semantic_for_reindex(index.semantic_root.as_deref());
    *index = WorkspaceIndex::build(&index.workspace_root, semantic)?;
    Ok(())
}

/// What a [`WatchPlan`] covers.
#[derive(Clone, Copy, Debug)]
pub enum PlanScope<'a> {
    /// Every crate, and each directory between the workspace root and a
    /// crate's root that no crate holds: the registrations a watch begins
    /// with.
    Workspace,
    /// One directory created after the watch began, planned for the crate
    /// whose own directory it is.
    NewDirectory(&'a Path),
    /// Files found after the watch began, in directories already watched: a
    /// watch for each one a crate gives a role.
    NewFiles(&'a [PathBuf]),
}

/// Recompute the profile of each crate in `changed`, and give back the
/// project-level checks, recomputed once, if any crate changed.
fn recompute_changed(
    crates: &mut BTreeMap<Box<str>, CrateIndex>,
    config: &WorkspaceConfig,
    workspace_root: &Path,
    changed: &BTreeSet<Box<str>>,
) -> Option<Box<[Violation]>> {
    if changed.is_empty() {
        return None;
    }
    for name in changed {
        if let Some(crate_index) = crates.get_mut(name) {
            recompute_aggregates(crate_index, config.gate());
        }
    }
    Some(compute_project_violations(
        crates,
        workspace_root,
        config.base(),
    ))
}

/// Run the whole-workspace structural checks over the indexed Rust files.
///
/// Mirrors the CLI's `run_project_checks`: build a [`ProjectContext`] and call
/// [`check_project`] with the base config. `cargo metadata` is loaded only when
/// the feature-boundary check needs it.
fn compute_project_violations(
    crates: &BTreeMap<Box<str>, CrateIndex>,
    workspace_root: &Path,
    config: &Config,
) -> Box<[Violation]> {
    let rust_files = collect_rust_files(crates);
    let shapes = collect_shapes(crates);
    let metadata = load_cargo_metadata_if_needed(config, workspace_root);
    let ctx = ProjectContext {
        rust_files: &rust_files,
        workspace_root,
        metadata: metadata.as_ref(),
        file_shapes: &shapes,
    };
    let mut violations = Vec::new();
    check_project(&ctx, config, &mut violations);
    violations.into_boxed_slice()
}

/// Collect every indexed Rust source path across all crates.
fn collect_rust_files(crates: &BTreeMap<Box<str>, CrateIndex>) -> Vec<String> {
    crates
        .values()
        .flat_map(|c| c.files.keys())
        .filter(|path| path.ends_with(".rs"))
        .map(ToString::to_string)
        .collect()
}

/// Collect every file shape across all crates, for the cross-file type checks.
fn collect_shapes(crates: &BTreeMap<Box<str>, CrateIndex>) -> Vec<FileShape> {
    crates
        .values()
        .flat_map(|c| c.shapes.values().cloned())
        .collect()
}

/// Run `cargo metadata` for the feature-boundary check, but only when it is
/// enabled and has rules. Failures fall back to skipping the check with a warning.
fn load_cargo_metadata_if_needed(config: &Config, workspace_root: &Path) -> Option<CargoMetadata> {
    match config.check_feature_boundary && !config.feature_boundaries.is_empty() {
        false => None,
        true => run_cargo_metadata(workspace_root),
    }
}

fn run_cargo_metadata(workspace_root: &Path) -> Option<CargoMetadata> {
    let output = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .current_dir(workspace_root)
        .output();
    let stdout = match output {
        Ok(out) if out.status.success() => out.stdout,
        Ok(out) => return skip_feature_boundary(&format!("exit status {}", out.status)),
        Err(error) => return skip_feature_boundary(&error.to_string()),
    };
    match serde_json::from_slice(&stdout) {
        Ok(metadata) => Some(metadata),
        Err(error) => skip_feature_boundary(&format!("unreadable output: {error}")),
    }
}

/// Warn that the feature-boundary check is skipped, and why.
fn skip_feature_boundary(reason: &str) -> Option<CargoMetadata> {
    drop(writeln!(
        std::io::stderr(),
        "warning: feature-boundary: `cargo metadata` unavailable ({reason}); skipping the check"
    ));
    None
}

#[cfg(feature = "semantic")]
fn load_semantic_for_reindex(workspace_root: Option<&Path>) -> Option<SemanticContext> {
    workspace_root.and_then(SemanticContext::load)
}

#[cfg(not(feature = "semantic"))]
fn load_semantic_for_reindex(workspace_root: Option<&Path>) -> Option<SemanticContext> {
    // Signature must mirror the `semantic` variant so both call sites compile.
    // `and` consumes the root and yields None, so there is nothing to suppress.
    workspace_root.and(None)
}
