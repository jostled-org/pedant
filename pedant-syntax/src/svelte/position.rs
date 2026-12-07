//! Byte offsets to component positions.

use super::model::ComponentPosition;

/// The byte offset where each line of a source starts.
pub(super) struct LineStarts(Box<[usize]>);

impl LineStarts {
    pub(super) fn new(source: &str) -> Self {
        let starts = std::iter::once(0)
            .chain(source.match_indices('\n').map(|(index, _)| index + 1))
            .collect();
        Self(starts)
    }

    /// The position of byte `offset`.
    pub(super) fn position(&self, offset: usize) -> ComponentPosition {
        let line = self.0.partition_point(|start| *start <= offset);
        let start = self.0.get(line.saturating_sub(1)).copied().unwrap_or(0);
        ComponentPosition {
            line,
            column: offset - start + 1,
        }
    }
}
