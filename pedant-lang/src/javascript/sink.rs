//! Where the tree tier puts what it finds.

use std::sync::Arc;

use pedant_syntax::tree_sitter::Node;
use pedant_types::{Capability, CapabilityFinding, FindingOrigin, Language, SourceLocation};

/// The findings of one source, in the making.
///
/// The `fs` write calls resolve after the walk, because a binding may be
/// declared below its first use. So the sink orders its findings by position
/// once, at the end, and a finding's place in the list does not depend on
/// which pass found it.
pub(super) struct Sink<'p> {
    path: &'p Arc<str>,
    language: Language,
    findings: Vec<CapabilityFinding>,
}

impl<'p> Sink<'p> {
    pub(super) fn new(path: &'p Arc<str>, language: Language) -> Self {
        Self {
            path,
            language,
            findings: Vec::new(),
        }
    }

    /// Record a finding at the start of `node`.
    pub(super) fn at(
        &mut self,
        node: Node<'_>,
        capability: Capability,
        evidence: &str,
        origin: FindingOrigin,
    ) {
        let start = node.start_position();
        self.at_position((start.row, start.column), capability, evidence, origin);
    }

    /// Record a finding at a zero-based `(row, column)`.
    pub(super) fn at_position(
        &mut self,
        (row, column): (usize, usize),
        capability: Capability,
        evidence: &str,
        origin: FindingOrigin,
    ) {
        self.findings.push(CapabilityFinding {
            capability,
            location: SourceLocation {
                file: Arc::clone(self.path),
                line: row + 1,
                column: column + 1,
            },
            evidence: Arc::from(evidence),
            origin: Some(origin),
            language: Some(self.language),
            execution_context: None,
            reachable: None,
        });
    }

    /// The findings in source order. The sort is stable, so two findings at one
    /// position keep the order they were found in.
    pub(super) fn into_ordered(mut self) -> Vec<CapabilityFinding> {
        self.findings
            .sort_by_key(|finding| (finding.location.line, finding.location.column));
        self.findings
    }
}
