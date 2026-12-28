//! What one relation answer says about one seed instance.
//!
//! The records are the graph's own, projected and not summarized. Parallel
//! edges stay parallel, a possible edge stays possible, a distance is the
//! minimum the walk measured, and an unresolved reference stays visible with
//! its gaps even where no edge answered it. Nothing here merges two pieces of
//! evidence into one, because two pieces of evidence are what a caller asked
//! about.

use pedant_graph::{ContainmentEdge, GraphEdge, GraphNodeId, GraphReference};
use pedant_types::ResolutionGap;
use serde::Serialize;

use crate::index::{ProjectHandle, StructureCoverage};

use super::entity::NavigationEntity;

/// Everything the induced selection of one walk retained.
///
/// Named rather than spelled inline because the three collections are one
/// answer: they are selected together, by one walk, and a constructor that took
/// them apart would let a caller state edges and containment rows from two
/// different selections.
pub(super) type InducedSelection = (
    Box<[GraphEdge]>,
    Box<[ContainmentEdge]>,
    Box<[GraphReference]>,
);

/// One node one walk reached, and how far away it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RelationNeighbor {
    node: GraphNodeId,
    distance: u32,
}

impl RelationNeighbor {
    /// One reached node at its minimum distance.
    pub(super) fn stated(node: GraphNodeId, distance: u32) -> Self {
        Self { node, distance }
    }

    /// The node the walk reached, inside the neighborhood's own project graph.
    pub fn node(self) -> GraphNodeId {
        self.node
    }

    /// The minimum number of selected steps that reach it.
    pub fn distance(self) -> u32 {
        self.distance
    }
}

/// One seed instance's neighborhood in one project graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RelationNeighborhood {
    project: ProjectHandle,
    seed: GraphNodeId,
    coverage: StructureCoverage,
    #[serde(skip_serializing_if = "<[ResolutionGap]>::is_empty")]
    incoming_gaps: Box<[ResolutionGap]>,
    #[serde(skip_serializing_if = "<[CallGap]>::is_empty")]
    call_gaps: Box<[CallGap]>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    unassigned_calls: std::collections::BTreeMap<ResolutionGap, u32>,
    neighbors: Box<[RelationNeighbor]>,
    nodes: Box<[NavigationEntity]>,
    edges: Box<[GraphEdge]>,
    containment: Box<[ContainmentEdge]>,
    unresolved: Box<[GraphReference]>,
}

impl RelationNeighborhood {
    /// Everything one walk of one seed instance retained.
    pub(super) fn stated(
        selected: (ProjectHandle, GraphNodeId, StructureCoverage),
        reached: (Box<[RelationNeighbor]>, Box<[NavigationEntity]>),
        induced: InducedSelection,
        warnings: Warnings,
    ) -> Self {
        let (project, seed, coverage) = selected;
        let (neighbors, nodes) = reached;
        let (edges, containment, unresolved) = induced;
        let uncertain = !warnings.incoming.is_empty()
            || !warnings.unassigned.is_empty()
            || warnings.unresolved_call
            || edges
                .iter()
                .any(|edge| edge.certainty() == pedant_graph::GraphCertainty::Possible);
        let coverage = match (coverage, uncertain) {
            (StructureCoverage::Resolved, true) => StructureCoverage::Possible,
            _ => coverage,
        };
        Self {
            project,
            seed,
            coverage,
            incoming_gaps: warnings.incoming.into_iter().collect(),
            unassigned_calls: warnings.unassigned,
            call_gaps: warnings.calls,
            neighbors,
            nodes,
            edges,
            containment,
            unresolved,
        }
    }

    /// The project graph this neighborhood was walked in.
    pub fn project(&self) -> ProjectHandle {
        self.project
    }

    /// The seed instance the walk started at.
    pub fn seed(&self) -> GraphNodeId {
        self.seed
    }

    /// What evidence stands behind it.
    pub fn coverage(&self) -> StructureCoverage {
        self.coverage
    }

    /// Selected possible calls in reference order.
    pub fn call_gaps(&self) -> &[CallGap] {
        &self.call_gaps
    }
    /// Unlinked calls that may still target this project, counted by reason.
    pub fn unassigned_calls(&self) -> &std::collections::BTreeMap<ResolutionGap, u32> {
        &self.unassigned_calls
    }

    /// Reasons callers of the seed may be missing even with no selected edges.
    pub fn incoming_gaps(&self) -> &[ResolutionGap] {
        &self.incoming_gaps
    }

    /// Every node the walk reached beyond the seed, in distance then node
    /// order.
    pub fn neighbors(&self) -> &[RelationNeighbor] {
        &self.neighbors
    }

    /// Every node of the induced selection, in node-id order, the seed
    /// included.
    pub fn nodes(&self) -> &[NavigationEntity] {
        &self.nodes
    }

    /// Every selected edge whose ends are both selected, in edge-id order.
    pub fn edges(&self) -> &[GraphEdge] {
        &self.edges
    }

    /// Every containment edge whose ends are both selected, in child order.
    pub fn containment(&self) -> &[ContainmentEdge] {
        &self.containment
    }

    /// Every reference a selected node states that no edge answered.
    pub fn unresolved(&self) -> &[GraphReference] {
        &self.unresolved
    }
}

/// A possible call that contributed one or more selected edges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallGap {
    /// The graph reference that produced these edges.
    pub reference: pedant_graph::GraphReferenceId,
    /// Reasons the resolver could only state possible targets.
    pub gaps: Box<[ResolutionGap]>,
}

#[derive(Default)]
pub(super) struct Warnings {
    pub incoming: std::collections::BTreeSet<ResolutionGap>,
    pub unassigned: std::collections::BTreeMap<ResolutionGap, u32>,
    pub calls: Box<[CallGap]>,
    pub unresolved_call: bool,
}
