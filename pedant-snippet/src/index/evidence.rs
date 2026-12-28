//! Index unlinked sites by their source and possible calls by their target.
//! A certainty filter may hide an edge without removing its uncertainty.
use pedant_graph::{CodeGraph, GraphNodeId, GraphReferenceId, GraphReferenceKind};
use pedant_types::{Language, ResolutionGap};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub(crate) struct Evidence {
    pub(crate) unresolved: BTreeMap<GraphNodeId, Vec<GraphReferenceId>>,
    pub(crate) incoming: BTreeMap<GraphNodeId, BTreeSet<ResolutionGap>>,
    pub(crate) unassigned: BTreeMap<ResolutionGap, u32>,
    pub(crate) local: bool,
}
impl Evidence {
    pub(super) fn of(language: Language, graph: &CodeGraph) -> Self {
        let mut evidence = Self {
            local: !matches!(language, Language::Rust | Language::Go),
            ..Self::default()
        };
        for site in graph.references() {
            if site.edges().is_empty() {
                evidence
                    .unresolved
                    .entry(site.source())
                    .or_default()
                    .push(site.id());
            }
            if evidence.local && site.kind() == GraphReferenceKind::Call {
                evidence.call(graph, site);
            }
        }
        evidence
    }
    fn call(&mut self, graph: &CodeGraph, site: &pedant_graph::GraphReference) {
        if site.edges().is_empty() {
            for reason in site
                .gaps()
                .iter()
                .filter(|g| **g != ResolutionGap::ExternalDefinition)
            {
                *self.unassigned.entry(*reason).or_default() += 1;
            }
        }
        if site.gaps().is_empty() {
            return;
        }
        for edge in site.edges().iter().filter_map(|id| graph.edge(*id)) {
            self.incoming
                .entry(edge.target())
                .or_default()
                .extend(site.gaps());
        }
    }
}
