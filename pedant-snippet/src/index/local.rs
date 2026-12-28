use super::{
    coverage::StructureCoverage,
    error::{CapacityCollection, CapacityOwner, CodeIntelligenceError, capacity},
    graph_budget::{GraphAdmission, GraphBudget},
    issue::{IndexIssue, IssueScope, IssueStage},
    project::ProjectKey,
    retained::RetainedGraph,
    seal::AdmittedAuthority,
    slice::{PendingSlice, SliceFailure, graph_failure},
    store::RepositorySourceStore,
};
use pedant_core::resolution::local::{Source, resolve};
use pedant_types::{Language, ResolutionReportLimits};
use std::{collections::BTreeMap, sync::Arc};

fn family(language: Language) -> Language {
    match language {
        Language::JavaScript => Language::TypeScript,
        Language::Hip | Language::Cuda => Language::Cpp,
        other => other,
    }
}
pub(super) fn extend(
    store: &RepositorySourceStore,
    mut slices: Vec<PendingSlice>,
    selection: super::config::Selection<'_>,
    admitted: &mut Vec<AdmittedAuthority>,
    issues: &mut Vec<IndexIssue>,
) -> Result<Vec<PendingSlice>, CodeIntelligenceError> {
    let boundaries = super::config::Boundaries::load(
        selection,
        store.limits().repository.max_source_file_bytes,
        admitted,
        issues,
    )?;
    let limits = store.limits();
    let mut groups = BTreeMap::new();
    let mut count = super::count::widened(admitted.len());
    let max = u64::from(limits.repository.max_authorities);
    for (path, source) in store.records().filter(|(_, source)| source.local.is_some()) {
        let language = family(source.language());
        for authority in boundaries.authorities(language, source.language(), path) {
            let group = groups.entry((language, authority));
            assign(group, path, source, &mut count, max)?;
        }
    }
    let mut budget = slices
        .iter()
        .fold(GraphBudget::new(limits.repository), |b, s| {
            b.spent(s.graph.graph())
        });
    for ((language, path), files) in groups {
        let unit = match synthetic(&path) {
            true => {
                let paths = files
                    .iter()
                    .map(|s| s.path.as_ref())
                    .collect::<Vec<_>>()
                    .join("\0");
                admitted.push(AdmittedAuthority {
                    path: Arc::clone(&path),
                    digest: super::read::digest(paths.as_bytes()),
                });
                "directory"
            }
            false => "project",
        };
        let key = ProjectKey::new(language, Arc::clone(&path), Arc::from(unit));
        match project(key, &files, budget.clamped(limits.graph_build)) {
            Ok(slice) => {
                budget = budget.spent(slice.graph.graph());
                slices.push(slice);
            }
            Err(failure) => record_failure(path, failure, issues)?,
        }
    }
    Ok(slices)
}
fn project(
    key: ProjectKey,
    files: &[Source<'_>],
    admission: GraphAdmission,
) -> Result<PendingSlice, SliceFailure> {
    let limits = admission.limits();
    let report = resolve(
        files,
        ResolutionReportLimits {
            max_units: limits.max_nodes(),
            max_definitions: limits.max_nodes(),
            max_references: limits.max_references(),
        },
    )
    .map_err(|error| resolution_failure(error, &admission))?;
    let graph = pedant_graph::build_local_graph(&report, limits)
        .map_err(|error| graph_failure(error, &admission))?;
    let sources = files
        .iter()
        .map(|s| super::slice::beneath(super::slice::directory_of(key.authority()), &s.path))
        .collect();
    Ok(PendingSlice {
        key,
        coverage: StructureCoverage::Resolved,
        sources,
        graph: RetainedGraph::Direct(Arc::new(graph)),
    })
}
fn resolution_failure(
    error: pedant_core::resolution::local::LocalError,
    admission: &GraphAdmission,
) -> SliceFailure {
    use pedant_core::resolution::local::LocalError;
    use pedant_graph::{GraphBuildError, GraphCollection};
    use pedant_types::ResolutionReportError as Report;
    let (collection, limit) = match error {
        LocalError::Report(Report::ReferenceCapacityExceeded { limit }) => {
            (GraphCollection::Reference, limit)
        }
        LocalError::Report(
            Report::DefinitionCapacityExceeded { limit } | Report::UnitCapacityExceeded { limit },
        ) => (GraphCollection::Node, limit),
        other => return SliceFailure::at(IssueStage::Resolution, other),
    };
    graph_failure(
        GraphBuildError::CapacityExceeded { collection, limit },
        admission,
    )
}

fn synthetic(path: &str) -> bool {
    path.ends_with('>')
}

fn record_failure(
    path: Arc<str>,
    mut failure: SliceFailure,
    issues: &mut Vec<IndexIssue>,
) -> Result<(), CodeIntelligenceError> {
    if failure.capacity_owner() == Some(CapacityOwner::Repository)
        && let Some(error) = failure.take_capacity()
    {
        return Err(error);
    }
    issues.push(IndexIssue::recorded(
        IssueScope::Project { authority: path },
        failure.stage,
        failure.code,
        Arc::from(failure.reason),
    ));
    Ok(())
}

type Group<'map, 'source> =
    std::collections::btree_map::Entry<'map, (Language, Arc<str>), Vec<Source<'source>>>;
fn assign<'a>(
    group: Group<'_, 'a>,
    path: &str,
    source: &'a super::source::StoredSource,
    count: &mut u64,
    max: u64,
) -> Result<(), CodeIntelligenceError> {
    if matches!(group, std::collections::btree_map::Entry::Vacant(_)) && synthetic(&group.key().1) {
        *count += 1;
    }
    if *count > max {
        return Err(capacity(
            CapacityOwner::Repository,
            CapacityCollection::Authority,
            *count,
            max,
        ));
    }
    let relative = super::config::relative(super::slice::directory_of(&group.key().1), path);
    if let Some(facts) = source.local.as_deref() {
        group.or_default().push(Source {
            path: Arc::from(relative),
            language: source.language(),
            structures: source.structures(),
            facts,
        });
    }
    Ok(())
}

/// Only a literal local include can admit an ambiguous .h file.
#[cfg(feature = "graph-cpp")]
pub(super) fn headers(
    store: &mut RepositorySourceStore,
    candidates: &[(Arc<str>, Language)],
    issues: &mut Vec<IndexIssue>,
) {
    let mut available: std::collections::BTreeSet<_> = candidates
        .iter()
        .filter(|(p, _)| p.ends_with(".h"))
        .map(|(p, _)| Arc::clone(p))
        .collect();
    if available.is_empty() {
        return;
    }
    let mut includes: Vec<_> = store
        .records()
        .flat_map(|(path, source)| header_paths(path, source))
        .collect();
    while let Some(path) = includes.pop() {
        let path = match available.take(path.as_str()) {
            Some(path) => path,
            None => continue,
        };
        match store.admit(&path, Language::Cpp) {
            Ok(source) => includes.extend(header_paths(&path, &source)),
            Err(error) => issues.push(IndexIssue::classified(IssueScope::File { path }, &error)),
        }
    }
}

#[cfg(feature = "graph-cpp")]
fn header_paths<'a>(
    path: &'a str,
    source: &'a super::source::StoredSource,
) -> impl Iterator<Item = String> + 'a {
    source
        .local
        .iter()
        .filter(|_| family(source.language()) == Language::Cpp)
        .flat_map(|facts| &facts.imports)
        .filter(|import| import.module.ends_with(".h"))
        .filter_map(move |import| {
            pedant_core::resolution::local::included_path(path, &import.module)
        })
}
