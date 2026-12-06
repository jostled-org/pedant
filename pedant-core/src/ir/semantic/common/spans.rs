//! The function definitions of one file, as a table of line spans.

use super::context::FnEntry;

/// Every function definition in a file, in source order, with the
/// definition that encloses each one.
///
/// Spans nest or are disjoint, so the definitions that hold a line form one
/// chain from the innermost outward. The innermost one answers for the line:
/// a line after a nested function ends belongs to the outer function again.
pub(in crate::ir::semantic) struct FnSpans {
    /// The definitions, sorted by start line (the order the file states them).
    entries: Box<[FnEntry]>,
    /// For each definition, the index of the innermost definition whose span
    /// holds it, if any.
    parents: Box<[Option<usize>]>,
}

impl FnSpans {
    /// The table of `entries`, which must be in source order.
    pub(in crate::ir::semantic) fn new(entries: Box<[FnEntry]>) -> Self {
        let mut open: Vec<usize> = Vec::new();
        let mut parents: Vec<Option<usize>> = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            while open
                .last()
                .and_then(|&top| entries.get(top))
                .is_some_and(|top| top.end_line < entry.start_line)
            {
                open.pop();
            }
            parents.push(open.last().copied());
            open.push(index);
        }
        Self {
            entries,
            parents: parents.into_boxed_slice(),
        }
    }

    /// The definitions, in source order.
    pub(in crate::ir::semantic) fn entries(&self) -> &[FnEntry] {
        &self.entries
    }

    /// The index of the innermost definition whose span holds the 1-based
    /// `line`, or `None` when the line lies outside every definition.
    ///
    /// Starts from the last definition that begins at or before the line and
    /// walks outward through its enclosing definitions: the depth of nesting,
    /// not the number of definitions.
    pub(in crate::ir::semantic) fn innermost(&self, line: usize) -> Option<usize> {
        let mut candidate = self
            .entries
            .partition_point(|entry| entry.start_line <= line)
            .checked_sub(1);
        while let Some(index) = candidate {
            let entry = self.entries.get(index)?;
            if line <= entry.end_line {
                return Some(index);
            }
            candidate = self.parents.get(index).copied().flatten();
        }
        None
    }
}
