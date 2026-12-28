//! The one build: root, authorities, projects, loose corpus, seal.
//!
//! The order is the contract. Projects load first, because a project loader
//! admits the sources its compilation closure reaches — including ones the
//! repository's ignore files exclude — and the loose corpus is defined as what
//! is left. Running the walk first would admit a project source as a loose file
//! and then have to reconcile two records of it.
//!
//! Fatal and degraded are decided here too. A root that is not a root and an
//! explicit authority that does not load are fatal, because both are the
//! caller's own statement about what to index. Everything else is recorded and
//! the build continues: a repository with one unreadable file still has an
//! answer for every other file.

#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use pedant_types::Language;

use super::authority::ProjectAuthority;
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
use super::authority_record::{BuildRecords, record_authorities};
use super::discovery;
use super::error::CodeIntelligenceError;
use super::issue::{IndexIssue, IssueScope, IssueStage};
use super::limits::CodeIntelligenceLimits;
#[cfg(feature = "test-support")]
use super::observe::WorkPhase;
use super::path::{CanonicalRoot, normalize};
use super::profile;
#[cfg(not(feature = "_producer"))]
use super::project::ProjectSlice;
use super::reuse::GraphReuse;
use super::seal;
#[cfg(any(
    feature = "graph-rust",
    feature = "graph-go",
    not(feature = "_producer")
))]
use super::seal::AdmittedAuthority;
use super::state::CodeIntelligenceState;
use super::store::RepositorySourceStore;

/// Index one repository beneath `root`.
pub(crate) fn build(
    root: &Path,
    authorities: &[ProjectAuthority],
    limits: CodeIntelligenceLimits,
    reuse: &mut GraphReuse,
) -> Result<CodeIntelligenceState, CodeIntelligenceError> {
    let root = CanonicalRoot::open(root)?;
    let explicit = validated(&root, authorities)?;
    let discovered = discovery::walk(&root, limits.repository)?;
    let selected = merged(&explicit, &discovered.authorities);

    let mut store = RepositorySourceStore::new(root.clone(), limits);
    #[cfg(feature = "test-support")]
    let work = Arc::clone(store.work());
    let mut issues = discovered.issues;
    #[cfg(all(
        feature = "_producer",
        not(any(feature = "graph-rust", feature = "graph-go"))
    ))]
    let slices = {
        let GraphReuse { .. } = reuse;
        Vec::new()
    };
    let mut admitted = Vec::new();
    #[cfg(feature = "test-support")]
    work.entered(WorkPhase::Resolution);
    #[cfg(any(
        feature = "graph-rust",
        feature = "graph-go",
        not(feature = "_producer")
    ))]
    let slices = selected_projects(
        &mut store,
        &root,
        reuse,
        &selected,
        &explicit,
        &mut issues,
        &mut admitted,
    )?;
    #[cfg(feature = "test-support")]
    work.entered(WorkPhase::LooseCorpus);
    loose(&mut store, &discovered.sources, &mut issues);
    #[cfg(feature = "graph-cpp")]
    super::local::headers(&mut store, &discovered.sources, &mut issues);
    #[cfg(all(feature = "_local", feature = "_producer"))]
    let slices = super::local::extend(
        &store,
        slices,
        (&root, &selected, &explicit),
        &mut admitted,
        &mut issues,
    )?;
    #[cfg(feature = "_producer")]
    let slices = super::slice::sealed(slices, limits)?;

    admitted.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(seal::seal(limits, &store, &admitted, slices, issues))
}

/// Every explicit authority, or the first reason one of them is not usable.
///
/// Fatal by design: a caller that named a project meant that project.
fn validated(
    root: &CanonicalRoot,
    authorities: &[ProjectAuthority],
) -> Result<Box<[ProjectAuthority]>, CodeIntelligenceError> {
    authorities
        .iter()
        .try_for_each(|authority| usable(root, authority))?;
    let mut validated = authorities.to_vec();
    validated.sort();
    validated.dedup();
    Ok(validated.into_boxed_slice())
}

/// Whether one explicit authority names a project this build can load.
fn usable(root: &CanonicalRoot, authority: &ProjectAuthority) -> Result<(), CodeIntelligenceError> {
    let path = normalize(authority.path())?;
    let canonical = root.resolve(path)?;
    let refusal = match (canonical.is_file(), profile::resolves(authority.language())) {
        (false, _) => "the explicit authority is not a file",
        (_, false) => "this build links no project loader for that language",
        (true, true) => return Ok(()),
    };
    Err(CodeIntelligenceError::Project {
        authority: Box::from(path),
        stage: IssueStage::Authority,
        reason: Box::from(refusal),
    })
}

/// Every authority to select, with automatic duplicates of an explicit one
/// removed, in one order that does not depend on how the caller listed them.
///
/// The whole selection is sorted together rather than kept in two halves. That
/// is what makes an outer authority load before an inner one it contains, so a
/// workspace claims its own members and each project is selected exactly once —
/// whichever half the member's manifest came from. The containment order is
/// [`ProjectAuthority`]'s own, stated there rather than here.
fn merged(
    explicit: &[ProjectAuthority],
    automatic: &[ProjectAuthority],
) -> Box<[ProjectAuthority]> {
    let mut selected: Vec<ProjectAuthority> = explicit.to_vec();
    selected.extend(
        automatic
            .iter()
            .filter(|candidate| profile::resolves(candidate.language()))
            .filter(|candidate| !stated(explicit, candidate))
            .cloned(),
    );
    selected.sort();
    selected.into_boxed_slice()
}

/// Whether an explicit authority already names the same project file.
fn stated(explicit: &[ProjectAuthority], candidate: &ProjectAuthority) -> bool {
    explicit
        .iter()
        .any(|held| held.path() == candidate.path() && held.language() == candidate.language())
}

/// Load every selected authority that an earlier one has not already claimed.
///
/// Every parameter is named. The two authority slices are the same type and the
/// pair that used to carry them made a transposition — selecting the caller's
/// explicit list and treating the whole discovery as fatal — a swap that
/// type-checks and compiles.
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
fn selected_projects(
    store: &mut RepositorySourceStore,
    root: &CanonicalRoot,
    reuse: &mut GraphReuse,
    selected: &[ProjectAuthority],
    explicit: &[ProjectAuthority],
    issues: &mut Vec<IndexIssue>,
    admitted: &mut Vec<AdmittedAuthority>,
) -> Result<Vec<super::slice::PendingSlice>, CodeIntelligenceError> {
    let mut records = BuildRecords { issues, admitted };
    let limits = *store.limits();
    let mut budget = super::graph_budget::GraphBudget::new(limits.repository);
    let mut claimed: BTreeSet<Arc<str>> = BTreeSet::new();
    let mut slices = Vec::new();

    for authority in selected
        .iter()
        .filter(|a| matches!(a.language(), Language::Rust | Language::Go))
    {
        // Asked of the borrowed path, not of an `Arc` built to ask it: the set
        // borrows as `str`, and a claimed authority is the ordinary case in a
        // workspace whose members each name the manifest that already claimed
        // them.
        if claimed.contains(authority.path()) {
            continue;
        }
        let path: Arc<str> = Arc::from(authority.path());
        let mut selection = select_one(
            store,
            root,
            (authority, &path),
            (reuse, &mut budget, selected),
        );
        edited_refusal(&selection, &path)?;
        if let Some(error) = fatal_capacity(&mut selection, authority, explicit) {
            return Err(error);
        }
        named_refusal(&selection, authority, explicit, &path)?;
        for failure in &selection.failures {
            records.issues.push(IndexIssue::recorded(
                IssueScope::Project {
                    authority: Arc::clone(&path),
                },
                failure.stage,
                failure.code,
                Arc::from(&*failure.reason),
            ));
        }
        record_authorities(root, &selection, &path, limits, &mut claimed, &mut records)?;
        slices.extend(selection.slices);
    }
    Ok(slices)
}

/// The refusal of a build that a manifest edit landed in.
///
/// The loader parsed one version of a manifest and the snapshot found another.
/// Degrading the project would publish an index of no tree that ever existed:
/// one project missing for a reason the repository does not hold. A live index
/// that then refused its next rebuild would keep that index as its last good
/// one. Refused instead, the build publishes nothing, a live index keeps the
/// index it already had, and the edit's own event asks for the next rebuild.
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
fn edited_refusal(
    selection: &super::slice::Selection,
    authority: &str,
) -> Result<(), CodeIntelligenceError> {
    match selection
        .failures
        .iter()
        .find(|failure| failure.is_edited_during_build())
    {
        Some(failure) => Err(CodeIntelligenceError::Project {
            authority: Box::from(authority),
            stage: failure.stage,
            reason: Box::from(&*failure.reason),
        }),
        None => Ok(()),
    }
}

/// A capacity that must end the build rather than degrade one automatic project.
///
/// Repository capacity is global. Authority capacity means project selection
/// itself was incomplete. A language or graph owner remains local for an
/// automatic project, but is fatal when the caller explicitly required the
/// authority or the exact nested member that produced the failed unit.
///
/// The search is for the first failure that is fatal *and* carries a typed
/// ceiling. Stopping at the first fatal one and then asking it for a capacity
/// answered nothing whenever that failure held none — and a later failure
/// holding a genuine repository refusal was never reached, so the build
/// reported an unrelated first failure in place of the ceiling that ended it.
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
fn fatal_capacity(
    selection: &mut super::slice::Selection,
    authority: &ProjectAuthority,
    explicit: &[ProjectAuthority],
) -> Option<CodeIntelligenceError> {
    // Asked once above the search: whether the caller named this authority is a
    // fact about the authority, and asked inside the closure it was one full
    // scan of the explicit list, with a string comparison per entry, for every
    // failure the selection carried.
    let named = explicit.contains(authority);
    selection.failures.iter_mut().find_map(|failure| {
        let fatal = named
            || failure.capacity_owner() == Some(super::error::CapacityOwner::Repository)
            || failure.stage == IssueStage::Authority
            || required_authority(failure, authority.language(), explicit).is_some();
        fatal.then(|| failure.take_capacity()).flatten()
    })
}

/// No graph producer is linked, so this build states no project at all.
///
/// The authorities are still walked and still not selected: a repository whose
/// `Cargo.toml` this build cannot load holds Rust sources it can still outline,
/// and `graph_coverage` is where that absence is stated rather than in an issue
/// on every manifest.
#[cfg(not(feature = "_producer"))]
fn selected_projects(
    _: &mut RepositorySourceStore,
    _: &CanonicalRoot,
    _: &mut GraphReuse,
    _: &[ProjectAuthority],
    _: &[ProjectAuthority],
    _: &mut Vec<IndexIssue>,
    _: &mut Vec<AdmittedAuthority>,
) -> Result<Box<[ProjectSlice]>, CodeIntelligenceError> {
    Ok(Box::new([]))
}

/// The fatal error an authority the caller named states when it refuses.
///
/// A discovered authority that fails is a degraded project, because nobody
/// asked for it by name. One the caller named is the caller's own statement
/// about what to index, so indexing the repository without it would answer a
/// question nobody asked.
///
/// The path travels as `&str` rather than as a shared handle: the one thing done
/// with it is the `Box<str>` the refusal carries, so retaining the authority's
/// own `Arc` and minting a second one from the required authority's path were
/// both a retention this function never uses — the second of them a whole copy
/// of the string, allocated to be copied again one line later.
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
fn named_refusal(
    selection: &super::slice::Selection,
    authority: &ProjectAuthority,
    explicit: &[ProjectAuthority],
    path: &str,
) -> Result<(), CodeIntelligenceError> {
    let refusal = match explicit.contains(authority) {
        true => selection.failures.first().map(|failure| (failure, path)),
        false => selection.failures.iter().find_map(|failure| {
            required_authority(failure, authority.language(), explicit)
                .map(|required| (failure, required.path()))
        }),
    };
    match refusal {
        Some((failure, required)) => Err(CodeIntelligenceError::Project {
            authority: Box::from(required),
            stage: failure.stage,
            reason: Box::from(&*failure.reason),
        }),
        None => Ok(()),
    }
}

/// The explicit authority whose claimed package produced one refusal.
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
fn required_authority<'authority>(
    failure: &super::slice::SliceFailure,
    language: Language,
    explicit: &'authority [ProjectAuthority],
) -> Option<&'authority ProjectAuthority> {
    let manifest = failure.required_manifest()?;
    explicit
        .iter()
        .find(|required| required.language() == language && required.path() == manifest)
}

/// Route one authority to its language's own loader.
#[cfg(any(feature = "graph-rust", feature = "graph-go"))]
fn select_one(
    store: &mut RepositorySourceStore,
    root: &CanonicalRoot,
    selecting: (&ProjectAuthority, &Arc<str>),
    work: (
        &mut GraphReuse,
        &mut super::graph_budget::GraphBudget,
        &[ProjectAuthority],
    ),
) -> super::slice::Selection {
    let (authority, path) = selecting;
    // Read out of the triple inside the arm that wants it rather than into
    // names above the match. Go takes the budget and the selected authorities,
    // which its module boundaries are compared with; Rust takes the graph store
    // and the budget. A build that links one producer would otherwise bind
    // what only the other one asks for.
    match authority.language() {
        #[cfg(feature = "graph-rust")]
        Language::Rust => super::rust_slices::select(store, root, path, (work.0, work.1)),
        #[cfg(feature = "graph-go")]
        Language::Go => super::go_slices::select(store, root, path, (work.1, work.2)),
        _ => super::slice::Selection {
            slices: Vec::new(),
            claimed: Box::new([]),
            parsed: Box::new([]),
            failures: Vec::new(),
        },
    }
}

/// Admit every recognized source no project slice already reached.
fn loose(
    store: &mut RepositorySourceStore,
    candidates: &[(Arc<str>, Language)],
    issues: &mut Vec<IndexIssue>,
) {
    for (path, language) in candidates {
        #[cfg(feature = "graph-cpp")]
        if path.ends_with(".h") {
            continue;
        }
        if store.retained(path).is_some() {
            continue;
        }
        if let Err(error) = store.admit(path, *language) {
            issues.push(IndexIssue::classified(
                IssueScope::File {
                    path: Arc::clone(path),
                },
                &error,
            ));
        }
    }
}
