//! The sites a walk has met, some of which a later node settles.

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::span_of;

use super::facts::{KotlinSite, KotlinSiteKind};

/// A site, and whether what the walk met since still lets it stand.
struct Candidate {
    site: KotlinSite,
    stands: bool,
}

/// Every site met so far, in source order.
#[derive(Default)]
pub(super) struct Found {
    candidates: Vec<Candidate>,
}

impl Found {
    /// Add a site that stands, and give its number.
    pub(super) fn state(&mut self, node: Node<'_>, kind: KotlinSiteKind, detail: &str) -> usize {
        self.candidates.push(Candidate {
            site: KotlinSite {
                kind,
                span: span_of(node),
                detail: Box::from(detail),
            },
            stands: true,
        });
        self.candidates.len() - 1
    }

    /// Decide whether site number `site` stands.
    pub(super) fn settle(&mut self, site: usize, stands: bool) {
        if let Some(candidate) = self.candidates.get_mut(site) {
            candidate.stands = stands;
        }
    }

    /// Write what a `catch` clause turned out to do into site number `site`.
    pub(super) fn settle_clause(&mut self, site: usize, throws: bool, ensures_active: bool) {
        if let Some(KotlinSiteKind::CatchClause(stated)) = self
            .candidates
            .get_mut(site)
            .map(|candidate| &mut candidate.site.kind)
        {
            stated.throws = throws;
            stated.ensures_active = ensures_active;
        }
    }

    /// Every site that stands, in source order.
    pub(super) fn standing(self) -> impl Iterator<Item = KotlinSite> {
        self.candidates
            .into_iter()
            .filter_map(|candidate| candidate.stands.then_some(candidate.site))
    }
}
