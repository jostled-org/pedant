use crate::projection::{
    assembly,
    draft::{PlacedFragment, ProjectionPlan, SourceFragment, StatedContainer, UnitPlan},
    placement::{DefinitionTable, RecordPlacement, SourceSet},
    state::ProjectionCapacity,
    validation,
};
use crate::{
    error::GraphBuildError, graph::CodeGraph, limits::GraphLimits, node::GraphNodeKind,
    reference::GraphReferenceKind,
};
use pedant_core::resolution::local::LocalResolution;
use pedant_types::{ReferenceKind, StructureKind, SymbolDefinition, SymbolKind};
use std::sync::Arc;

/// Project a closed syntactic report with one source per unit.
pub fn build_local_graph(
    resolution: &LocalResolution,
    limits: GraphLimits,
) -> Result<CodeGraph, GraphBuildError> {
    let report = resolution.report();
    let resolved = validation::resolved_references(report)?;
    let units = report
        .units()
        .iter()
        .map(|unit| UnitPlan {
            key: Arc::from(unit.key()),
            language: unit.language(),
            container: Some(StatedContainer {
                name: Arc::from(unit.key()),
                kind: GraphNodeKind::Container {
                    level: Arc::from("module"),
                },
            }),
            parent: None,
            sources: Box::new([Arc::from(unit.key())]),
        })
        .collect();
    let sources = SourceSet::new(units)?;
    let capacity = ProjectionCapacity::stated(report.units().len(), report, &resolved, 0);
    let table = DefinitionTable::new(report, &sources)?;
    let records = RecordPlacement::stated(report, &resolved, (&sources, &table))?;
    let fragments = sources
        .placed()
        .iter()
        .zip(records.stated.iter())
        .map(|(placed, stated)| {
            Ok(PlacedFragment {
                unit: placed.unit,
                fragment: Arc::new(SourceFragment::derived(
                    (placed, &table),
                    stated,
                    (definition_kind, reference_kind),
                )?),
            })
        })
        .collect::<Result<_, GraphBuildError>>()?;
    assembly::assemble(
        &ProjectionPlan {
            tier: report.tier(),
            units: sources.finish(),
            declarations: Box::new([]),
            fragments,
            definitions: records.definitions,
            references: records.references,
            dependencies: Box::new([]),
            capacity,
        },
        limits,
    )
}
fn definition_kind(def: &SymbolDefinition) -> Result<GraphNodeKind, GraphBuildError> {
    let declaration = Arc::from(StructureKind::from(def.kind()).token());
    Ok(match def.kind() {
        SymbolKind::Function | SymbolKind::Method => GraphNodeKind::Function { declaration },
        SymbolKind::Module | SymbolKind::Package => GraphNodeKind::Container { level: declaration },
        SymbolKind::Field | SymbolKind::Static | SymbolKind::Constant | SymbolKind::Variable => {
            GraphNodeKind::Value { declaration }
        }
        _ => GraphNodeKind::Type { declaration },
    })
}
fn reference_kind(kind: ReferenceKind) -> Option<GraphReferenceKind> {
    match kind {
        ReferenceKind::Call => Some(GraphReferenceKind::Call),
        ReferenceKind::Import => Some(GraphReferenceKind::Import),
        ReferenceKind::Type | ReferenceKind::Value => Some(GraphReferenceKind::Reference),
        ReferenceKind::Implementation | ReferenceKind::Module => None,
    }
}
