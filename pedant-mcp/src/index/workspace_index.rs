use std::collections::BTreeMap;
use std::io::Write;
use std::ops::Bound;
use std::path::{Path, PathBuf};

use pedant_core::gate::GateVerdict;
use pedant_core::project::{CargoMetadata, FileShape, ProjectContext, check_project};
use pedant_core::{AnalysisResult, Config, SemanticContext, Violation};
use pedant_types::{AnalysisTier, CapabilityProfile};

use super::config::{self, WorkspaceConfig};
use super::crate_index::{self, CrateIndex, analyze_role, recompute_aggregates};
use super::error::{IndexError, Unreadable};
use super::layout::FileRole;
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

    /// Incrementally re-analyze a single file and update its owning crate's cache.
    ///
    /// The owning crate and the file's role come from the same layout rules
    /// startup indexing reads, so a reindex of an unchanged file states the
    /// startup answer again. A path no crate holds has nothing to analyze, and
    /// any stale entry for it is dropped. Path overrides are re-resolved so the
    /// file's effective config stays correct, and the project-level checks are
    /// recomputed since the file set may have changed.
    pub fn reindex_file(&mut self, path: &Path) -> Result<(), IndexError> {
        let Some((owner, role)) = locate(&self.crates, path) else {
            self.remove_file(path);
            return Ok(());
        };
        let semantic = match role {
            FileRole::RustSource | FileRole::BuildScript => {
                load_semantic_for_reindex(self.semantic_root.as_deref())
            }
            FileRole::NonRust | FileRole::Manifest => None,
        };
        let Some(analyzed) = analyze_role(role, path, &self.config, semantic.as_ref())? else {
            // A path override disabled analysis for this file; drop any stale entry.
            self.remove_file(path);
            return Ok(());
        };

        let key: Box<str> = path.to_string_lossy().into();
        if let Some(crate_index) = self.crates.get_mut(&owner) {
            crate_index.insert(key.clone(), analyzed);
            recompute_aggregates(crate_index, self.config.gate());
        }
        self.clear_degraded(path);
        self.project_violations =
            compute_project_violations(&self.crates, &self.workspace_root, self.config.base());
        Ok(())
    }

    /// Drop the cached result of `path`, and of every file below it, and
    /// recompute each owning crate's profile.
    ///
    /// `path` is a file that is gone, or a directory that left the tree with
    /// everything in it: a move out of the tree reports the directory alone,
    /// never the files inside it. A path no crate holds changes nothing beyond
    /// clearing degraded marks.
    pub fn remove_file(&mut self, path: &Path) {
        let path_lossy = path.to_string_lossy();
        for key in keys_at_or_below(&self.degraded_files, path, &path_lossy) {
            self.degraded_files.remove(&key);
        }
        let mut removed_any = false;
        for crate_index in self.crates.values_mut() {
            let gone = keys_at_or_below(&crate_index.files, path, &path_lossy);
            gone.iter().for_each(|key| {
                crate_index.remove(key);
            });
            if !gone.is_empty() {
                recompute_aggregates(crate_index, self.config.gate());
                removed_any = true;
            }
        }
        if removed_any {
            self.project_violations =
                compute_project_violations(&self.crates, &self.workspace_root, self.config.base());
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
            PlanScope::Workspace => watch_plan::plan(layouts),
            PlanScope::NewDirectory(directory) => {
                watch_plan::plan_new_directory(layouts, directory)
            }
            PlanScope::NewFiles(files) => watch_plan::plan_new_files(layouts, files),
        }
    }
}

/// The keys of `map` that name `path`, spelled `text`, or a path below it.
///
/// Found by range: every key that starts with `text` sorts in one run from
/// `text` onwards, and the component check drops a sibling such as `src/a0`
/// that shares the text of `src/a` without lying below it.
fn keys_at_or_below<V>(map: &BTreeMap<Box<str>, V>, path: &Path, text: &str) -> Vec<Box<str>> {
    map.range::<str, _>((Bound::Included(text), Bound::Unbounded))
        .map(|(key, _)| key)
        .take_while(|key| key.starts_with(text))
        .filter(|key| Path::new(key.as_ref()).starts_with(path))
        .cloned()
        .collect()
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
    /// Every crate: the registrations a watch begins with.
    Workspace,
    /// One directory created after the watch began, planned for the crate
    /// whose own directory it is.
    NewDirectory(&'a Path),
    /// Files found after the watch began, in directories already watched: a
    /// watch for each one a crate gives a role.
    NewFiles(&'a [PathBuf]),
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

/// The crate that holds `path`, and what the file is to it.
///
/// A build script belongs to the crate whose manifest names it, wherever it
/// lives. Any other file belongs to the deepest crate root whose layout holds
/// it; the package boundary already keeps a parent crate from claiming a
/// nested package's files.
fn locate(crates: &BTreeMap<Box<str>, CrateIndex>, path: &Path) -> Option<(Box<str>, FileRole)> {
    crates
        .iter()
        .filter_map(|(name, crate_index)| {
            crate_index
                .layout
                .role(path)
                .map(|role| (name, role, crate_index.layout.root().components().count()))
        })
        .max_by_key(|(_, role, depth)| (*role == FileRole::BuildScript, *depth))
        .map(|(name, role, _)| (name.clone(), role))
}
