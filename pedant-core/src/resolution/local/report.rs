use super::{catalog::Catalog, lookup::Targets};
use pedant_syntax::local::{FileFacts, Site};
use pedant_types::{
    CandidateInput, Language, ReferenceKind, ResolutionCertainty, ResolutionGap, ResolutionReport,
    ResolutionReportBuilder, ResolutionReportError, ResolutionReportLimits, ResolutionTier,
    ResolutionUnitHandle, SourceSpan, StructureRecord,
};
use std::sync::Arc;

/// A parsed file with a path relative to the project authority.
pub struct Source<'a> {
    /// Normalized path within this snapshot.
    pub path: Arc<str>,
    /// Grammar used to parse the source.
    pub language: Language,
    /// Physical declaration inventory.
    pub structures: &'a [StructureRecord],
    /// Binding sites from the same parse.
    pub facts: &'a FileFacts,
}
impl Source<'_> {
    pub(super) fn span(&self, site: &Site) -> SourceSpan {
        SourceSpan::new(Arc::clone(&self.path), site.start, site.end)
    }
}
#[derive(Debug, thiserror::Error)]
/// Why this project could not produce a complete resolution.
pub enum LocalError {
    #[error(transparent)]
    /// A report invariant or budget failed.
    Report(#[from] ResolutionReportError),
    #[error("inconsistent local source inventory for {0}")]
    /// A declaration and its source disagreed.
    Inventory(Arc<str>),
    #[error("local resolution exceeded its bounded lookup budget")]
    /// Too many import steps or candidates.
    LookupLimit,
}
/// Validated resolution for one local project.
pub struct LocalResolution(ResolutionReport);
impl LocalResolution {
    /// The language-neutral report for projection.
    pub fn report(&self) -> &ResolutionReport {
        &self.0
    }
}
/// Resolve only facts in this snapshot. No filesystem or process access.
pub fn resolve(
    files: &[Source<'_>],
    limits: ResolutionReportLimits,
) -> Result<LocalResolution, LocalError> {
    let mut builder = ResolutionReportBuilder::new(ResolutionTier::Syntactic, limits);
    let mut catalog = Catalog::new(files);
    let units = files
        .iter()
        .enumerate()
        .map(|(id, file)| {
            let unit = builder.add_unit(
                file.language,
                Arc::clone(&file.path),
                Arc::clone(&file.path),
            )?;
            catalog.register(id, &unit, &mut builder)?;
            Ok(unit)
        })
        .collect::<Result<Vec<_>, LocalError>>()?;
    for (id, unit) in units.iter().enumerate() {
        let mut emitter = Emitter {
            catalog: &catalog,
            builder: &mut builder,
            id,
            unit,
        };
        emitter.emit()?;
    }
    Ok(LocalResolution(builder.finish()?))
}
struct Emitter<'a, 'src> {
    catalog: &'a Catalog<'src>,
    builder: &'a mut ResolutionReportBuilder,
    id: usize,
    unit: &'a ResolutionUnitHandle,
}
impl Emitter<'_, '_> {
    fn emit(&mut self) -> Result<(), LocalError> {
        let facts = self.catalog.files[self.id].facts;
        for call in &facts.calls {
            let kind = match call.component {
                true => ReferenceKind::Value,
                false => ReferenceKind::Call,
            };
            let mut targets = super::lookup::lookup(self.catalog, self.id, call)?;
            targets.gaps.extend(call.uncertainty);
            self.reference(kind, &call.callee, &call.site, targets)?;
        }
        for import in &facts.imports {
            let targets = super::lookup::imported(self.catalog, self.id, import)?;
            self.reference(ReferenceKind::Import, &import.alias, &import.site, targets)?;
        }
        Ok(())
    }
    fn reference(
        &mut self,
        kind: ReferenceKind,
        text: &str,
        site: &Site,
        mut targets: Targets,
    ) -> Result<(), LocalError> {
        let file = &self.catalog.files[self.id];
        let owner = self.catalog.owner(self.id, site.owner)?;
        let handle = self.builder.add_reference(
            self.unit,
            kind,
            Arc::from(text),
            file.span(site),
            owner.map(|i| &self.catalog.defs[i].handle),
        )?;
        if targets.ids.len() > 1 {
            targets.gaps.insert(ResolutionGap::Ambiguous);
        }
        if targets.ids.is_empty() && targets.gaps.is_empty() {
            targets.gaps.insert(ResolutionGap::MissingDefinition);
        }
        for id in &targets.ids {
            targets.gaps.extend(self.catalog.defs[*id].fact.uncertainty);
        }
        let certainty = match targets.gaps.is_empty() {
            true => ResolutionCertainty::Resolved,
            false => ResolutionCertainty::Possible,
        };
        let inputs = targets
            .ids
            .into_iter()
            .map(|id| CandidateInput::new(self.catalog.defs[id].handle.clone(), certainty))
            .collect();
        self.builder
            .set_resolution(&handle, inputs, targets.gaps.into_iter().collect())?;
        Ok(())
    }
}
