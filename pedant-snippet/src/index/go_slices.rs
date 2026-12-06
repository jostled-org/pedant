//! One Go authority's module slice.
//!
//! A Go project is one graph: the main module together with every local
//! replacement it admitted. Those replacements are claimed, so a nested `go.mod`
//! that another selected module replaces is not selected a second time as its
//! own main module — while a nested module nobody replaces stays independent
//! and gets its own slice.
//!
//! Where a module ends is decided twice: once when the build discovered the
//! repository's `go.mod` files, and again when the snapshot's package walk asks
//! each directory whether it holds one. A manifest that appears or vanishes in
//! between moves a module's edge without changing any manifest the project
//! parsed, so the two answers are compared, and a slice built across a moved
//! edge is an edit that landed during the build.

use std::sync::Arc;

use pedant_core::resolution::go::{
    GoProject, GoProjectError, GoResolutionError, GoResolutionSnapshot, GoResolver,
    GoSnapshotError, GoSourceFault,
};
use pedant_syntax::go::GoFactError;
use pedant_types::Language;

use super::authority::ProjectAuthority;
use super::coverage::StructureCoverage;
use super::error::{CapacityCollection, CapacityOwner, CodeIntelligenceError};
use super::graph_budget::GraphBudget;
use super::issue::IssueStage;
use super::path::CanonicalRoot;
use super::project::ProjectKey;
use super::provider::ScopedSources;
use super::retained::RetainedGraph;
use super::seal::AdmittedAuthority;
use super::slice::{PendingSlice, Selection, SliceFailure, beneath, directory_of, graph_failure};
use super::store::RepositorySourceStore;

/// The `go.mod` file name a module boundary holds.
const MANIFEST: &str = "go.mod";

/// Load one Go authority and resolve the module graph it states.
///
/// `known` is every authority this build selected, which is where its
/// discovered `go.mod` files are compared with the snapshot's own boundaries.
pub(crate) fn select(
    store: &mut RepositorySourceStore,
    root: &CanonicalRoot,
    authority: &Arc<str>,
    work: (&mut GraphBudget, &[ProjectAuthority]),
) -> Selection {
    let (budget, known) = work;
    let limits = *store.limits();
    let directory = directory_of(authority);
    let project = match GoProject::load(&root.as_path().join(directory), limits.go) {
        Ok(project) => project,
        Err(error) => {
            let stated = project_capacity(&error);
            let edited = vanished(&error);
            return Selection::refused(
                SliceFailure::stated(IssueStage::Authority, stated, error)
                    .edited_during_build(edited),
            );
        }
    };

    let claimed = project
        .modules()
        .map(|module| beneath(directory, module.manifest()))
        .collect();
    let parsed = project
        .modules()
        .map(|module| AdmittedAuthority {
            path: beneath(directory, module.manifest()),
            digest: *module.manifest_digest(),
        })
        .collect();
    let key = ProjectKey::new(
        Language::Go,
        Arc::clone(authority),
        Arc::from(project.root_module().path()),
    );
    let scope = BuildScope {
        root,
        directory,
        known,
    };
    let (slices, failures) = match resolve(store, &project, &scope, key, budget, limits.graph_build)
    {
        Ok(slice) => (vec![slice], Vec::new()),
        Err(failure) => (Vec::new(), vec![failure]),
    };
    Selection {
        slices,
        claimed,
        parsed,
        failures,
    }
}

/// Where one Go project sits in the build, and what the build discovered.
struct BuildScope<'a> {
    root: &'a CanonicalRoot,
    /// The project's directory, repository-relative.
    directory: &'a str,
    /// Every authority the build selected.
    known: &'a [ProjectAuthority],
}

/// Snapshot, resolve, and build one module graph through the shared store.
fn resolve(
    store: &mut RepositorySourceStore,
    project: &GoProject,
    scope: &BuildScope<'_>,
    key: ProjectKey,
    budget: &mut GraphBudget,
    configured: pedant_graph::GraphLimits,
) -> Result<PendingSlice, SliceFailure> {
    let directory = scope.directory;
    let mut scoped = ScopedSources::new(store, directory);
    let snapshot = match project.snapshot_resolution_with_provider(&mut scoped) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let provider = scoped.take_capacity();
            let stated = snapshot_capacity(&error);
            return Err(SliceFailure::from_provider(
                IssueStage::Snapshot,
                provider,
                stated,
                error,
            ));
        }
    };
    let sources = scoped.reached();
    if let Some(moved) = moved_boundary(scope, project, &snapshot, &sources) {
        return Err(SliceFailure::at(IssueStage::Snapshot, moved).edited_during_build(true));
    }
    let resolution = GoResolver::resolve_syntactic(&snapshot).map_err(|error| {
        let stated = resolution_capacity(&error);
        SliceFailure::stated(IssueStage::Resolution, stated, error)
    })?;
    let admission = budget.clamped(configured);
    let graph =
        pedant_graph::build_go_graph_with_limits(&snapshot, &resolution, admission.limits())
            .map_err(|error| graph_failure(error, &admission))?;
    *budget = budget.spent(&graph);
    Ok(PendingSlice {
        key,
        coverage: StructureCoverage::Resolved,
        sources,
        graph: RetainedGraph::Direct(Arc::new(graph)),
    })
}

/// Whether a load refused because the discovered manifest is no longer there.
///
/// The build found this `go.mod` before it loaded it, so a root that holds no
/// manifest now, a manifest that is gone when it is read, or one replaced while
/// it was read, is an edit that landed during the build rather than a project
/// that cannot load.
fn vanished(error: &GoProjectError) -> bool {
    match error {
        GoProjectError::InvalidRoot { .. } | GoProjectError::ManifestReplaced { .. } => true,
        GoProjectError::ManifestRead { source, .. } => {
            source.kind() == std::io::ErrorKind::NotFound
        }
        GoProjectError::OutOfRoot { .. }
        | GoProjectError::NonUtf8Path { .. }
        | GoProjectError::PathRead { .. }
        | GoProjectError::ManifestParse { .. }
        | GoProjectError::MissingModuleDeclaration { .. }
        | GoProjectError::DuplicateRequirement { .. }
        | GoProjectError::DuplicateExclusion { .. }
        | GoProjectError::DuplicateReplacement { .. }
        | GoProjectError::InvalidVersion { .. }
        | GoProjectError::ExcludedRequirement { .. }
        | GoProjectError::MissingReplacementManifest { .. }
        | GoProjectError::ReplacementModuleMismatch { .. }
        | GoProjectError::ConflictingLocalModules { .. }
        | GoProjectError::MissingAdmittedModule { .. }
        | GoProjectError::ManifestLimitExceeded { .. }
        | GoProjectError::DependencyDepthLimitExceeded { .. } => false,
    }
}

/// The module edge that moved between discovery and the snapshot, if one did.
///
/// Two directions. A boundary the walk stopped at that the build did not
/// discover, where the build's walk would have seen it, is a `go.mod` that
/// appeared. A discovered `go.mod` beneath this project, in a directory that is
/// none of its modules, with a source this slice reached beneath it, is one the
/// walk crossed because it had vanished.
fn moved_boundary(
    scope: &BuildScope<'_>,
    project: &GoProject,
    snapshot: &GoResolutionSnapshot,
    sources: &[Arc<str>],
) -> Option<String> {
    let discovered: Box<[&str]> = scope
        .known
        .iter()
        .filter(|authority| authority.language() == Language::Go)
        .map(ProjectAuthority::path)
        .collect();
    let appeared = snapshot
        .module_boundaries()
        .iter()
        .map(|boundary| beneath(scope.directory, &format!("{boundary}/{MANIFEST}")))
        .find(|manifest| {
            !discovered.contains(&&**manifest) && super::discovery::reaches(scope.root, manifest)
        });
    let modules: Box<[Arc<str>]> = project
        .modules()
        .map(|module| beneath(scope.directory, module.directory()))
        .collect();
    let crossed = discovered
        .iter()
        .map(|manifest| directory_of(manifest))
        .filter(|held| {
            within(held, scope.directory) && !modules.iter().any(|module| &**module == *held)
        })
        .find(|held| sources.iter().any(|source| within(source, held)));
    match (appeared, crossed) {
        (Some(manifest), _) => Some(format!(
            "{manifest} appeared after the build discovered this project's modules"
        )),
        (None, Some(held)) => Some(format!(
            "{held}/{MANIFEST} vanished after the build discovered this project's modules"
        )),
        (None, None) => None,
    }
}

/// Whether `path` lies strictly beneath `directory`, both repository-relative.
fn within(path: &str, directory: &str) -> bool {
    match directory.is_empty() {
        true => !path.is_empty(),
        false => path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/')),
    }
}

/// A Go provider refusal that crossed one of its own ceilings.
///
/// Every other variant is named rather than left to a catch-all. The upstream
/// enum states no `#[non_exhaustive]`, so a capacity variant added to it would
/// otherwise fall through to a `Debug`-rendered prose refusal and lose the
/// ceiling it names — silently, and to every reader downstream.
pub(crate) fn source_capacity(error: &GoSourceFault) -> Option<CodeIntelligenceError> {
    match error {
        GoSourceFault::SourceFiles { ceiling } => {
            Some(narrow_capacity(CapacityCollection::File, *ceiling))
        }
        GoSourceFault::SourceBytes { ceiling } => {
            Some(wide_capacity(CapacityCollection::FileBytes, *ceiling))
        }
        GoSourceFault::TotalBytes { ceiling } => {
            Some(wide_capacity(CapacityCollection::TotalBytes, *ceiling))
        }
        GoSourceFault::FactExtraction(error) => fact_capacity(error),
        GoSourceFault::Unreadable(_)
        | GoSourceFault::Replaced { .. }
        | GoSourceFault::OutOfRoot { .. }
        | GoSourceFault::NonUtf8Path { .. }
        | GoSourceFault::PathRead { .. }
        | GoSourceFault::NonUtf8 { .. }
        | GoSourceFault::Unparsed { .. }
        | GoSourceFault::Incomplete(_)
        | GoSourceFault::MissingPackageClause
        | GoSourceFault::Refused { .. }
        | GoSourceFault::StructureProjection { .. } => None,
    }
}

/// A Go project refusal that crossed one project-loader ceiling.
///
/// Every other variant named, for the reason [`source_capacity`] names its own.
fn project_capacity(error: &GoProjectError) -> Option<CodeIntelligenceError> {
    match error {
        GoProjectError::ManifestLimitExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::Manifest, *limit))
        }
        GoProjectError::DependencyDepthLimitExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::DependencyDepth, *limit))
        }
        GoProjectError::InvalidRoot { .. }
        | GoProjectError::OutOfRoot { .. }
        | GoProjectError::NonUtf8Path { .. }
        | GoProjectError::PathRead { .. }
        | GoProjectError::ManifestRead { .. }
        | GoProjectError::ManifestReplaced { .. }
        | GoProjectError::ManifestParse { .. }
        | GoProjectError::MissingModuleDeclaration { .. }
        | GoProjectError::DuplicateRequirement { .. }
        | GoProjectError::DuplicateExclusion { .. }
        | GoProjectError::DuplicateReplacement { .. }
        | GoProjectError::InvalidVersion { .. }
        | GoProjectError::ExcludedRequirement { .. }
        | GoProjectError::MissingReplacementManifest { .. }
        | GoProjectError::ReplacementModuleMismatch { .. }
        | GoProjectError::ConflictingLocalModules { .. }
        | GoProjectError::MissingAdmittedModule { .. } => None,
    }
}

/// A Go snapshot refusal that crossed one snapshot ceiling.
///
/// Every other variant named, for the reason [`source_capacity`] names its own.
fn snapshot_capacity(error: &GoSnapshotError) -> Option<CodeIntelligenceError> {
    match error {
        GoSnapshotError::DirectoryEntryLimitExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::DirectoryEntry, *limit))
        }
        GoSnapshotError::UnitLimitExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::Unit, *limit))
        }
        GoSnapshotError::SourceFileLimitExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::File, *limit))
        }
        GoSnapshotError::SourceBytesLimitExceeded { limit, .. } => {
            Some(wide_capacity(CapacityCollection::FileBytes, *limit))
        }
        GoSnapshotError::TotalSourceBytesLimitExceeded { limit } => {
            Some(wide_capacity(CapacityCollection::TotalBytes, *limit))
        }
        GoSnapshotError::RetainedFactsExceeded { limit, .. } => {
            Some(narrow_capacity(CapacityCollection::Fact, *limit))
        }
        GoSnapshotError::RetainedDepthExceeded { limit, .. } => {
            Some(narrow_capacity(CapacityCollection::SyntaxDepth, *limit))
        }
        GoSnapshotError::FactExtraction { source, .. } => fact_capacity(source),
        GoSnapshotError::OutOfRoot { .. }
        | GoSnapshotError::NonUtf8Path { .. }
        | GoSnapshotError::PathRead { .. }
        | GoSnapshotError::DirectoryRead { .. }
        | GoSnapshotError::SourceRead { .. }
        | GoSnapshotError::UnnormalizedPath { .. }
        | GoSnapshotError::NonUtf8Source { .. }
        | GoSnapshotError::UnparsedSource { .. }
        | GoSnapshotError::IncompleteSource { .. }
        | GoSnapshotError::MissingPackageClause { .. }
        | GoSnapshotError::AlreadyRefused { .. }
        | GoSnapshotError::StructureProjection { .. }
        | GoSnapshotError::MissingStoredSource { .. }
        | GoSnapshotError::ConflictingPackageClause { .. } => None,
    }
}

/// One bounded Go fact-walk refusal.
///
/// Every other variant named, for the reason [`source_capacity`] names its own.
fn fact_capacity(error: &GoFactError) -> Option<CodeIntelligenceError> {
    match error {
        GoFactError::SyntaxDepthExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::SyntaxDepth, *limit))
        }
        GoFactError::FactCapacityExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::Fact, *limit))
        }
        GoFactError::LanguageMismatch { .. } | GoFactError::DeclarationMapping { .. } => None,
    }
}

/// A Go resolver refusal that crossed a candidate, comparison, or report ceiling.
///
/// Every other variant named, for the reason [`source_capacity`] names its own.
fn resolution_capacity(error: &GoResolutionError) -> Option<CodeIntelligenceError> {
    match error {
        GoResolutionError::CandidateLimitExceeded { limit } => {
            Some(narrow_capacity(CapacityCollection::Candidate, *limit))
        }
        GoResolutionError::InterfaceComparisonLimitExceeded { limit } => Some(narrow_capacity(
            CapacityCollection::InterfaceComparison,
            *limit,
        )),
        GoResolutionError::Report(error) => super::slice::report_capacity(CapacityOwner::Go, error),
        GoResolutionError::UnitMapping { .. }
        | GoResolutionError::UnitCountMismatch { .. }
        | GoResolutionError::DefinitionMapping { .. }
        | GoResolutionError::UnknownFile { .. }
        | GoResolutionError::UnsupportedDefinitionKind { .. }
        | GoResolutionError::UnsupportedReferenceKind { .. }
        | GoResolutionError::InvalidCoordinate { .. } => None,
    }
}

/// One first-excess refusal owned by Go, for a ceiling published as `u32`.
fn narrow_capacity(collection: CapacityCollection, limit: u32) -> CodeIntelligenceError {
    super::slice::language_capacity(CapacityOwner::Go, collection, limit)
}

/// The same, for a Go ceiling its owner already publishes as `u64`.
fn wide_capacity(collection: CapacityCollection, limit: u64) -> CodeIntelligenceError {
    super::slice::language_capacity_u64(CapacityOwner::Go, collection, limit)
}
