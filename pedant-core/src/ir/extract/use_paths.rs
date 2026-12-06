//! Projection of the authoritative reference sites into the flat qualified
//! path list capability detection consumes.
//!
//! Import trees and expression paths are walked once, by the site collector.
//! This pass only selects: every `use` leaf and every expression path passes
//! through at its own position, so each callable owns the paths its own body
//! writes. Repeating a path is not deduplicated: a path written again at
//! another position, in the same callable or another, is another piece of
//! evidence. Import sites keep their `use` item's start coordinate, so a
//! projected fact reports the position it always has.

use crate::ir::facts::UsePathFact;
use crate::ir::sites::{ReferenceOrigin, ReferenceSite};

/// The qualified paths one source's reference sites project onto.
pub(super) fn project_use_paths(references: &[ReferenceSite]) -> Box<[UsePathFact]> {
    references.iter().filter_map(projected).collect()
}

fn projected(site: &ReferenceSite) -> Option<UsePathFact> {
    match site.origin() {
        ReferenceOrigin::Import | ReferenceOrigin::ExpressionPath => Some(UsePathFact {
            path: site.text.clone(),
            span: site.range.start,
            containing_fn: site.containing_fn(),
        }),
        _ => None,
    }
}
