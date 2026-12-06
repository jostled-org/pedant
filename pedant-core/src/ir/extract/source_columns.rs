//! The conversion between `syn` character columns and rust-analyzer UTF-8
//! byte columns, over the text the syntax tree was parsed from.
//!
//! Every IR span counts columns in characters, as `syn` does. Semantic
//! analysis counts them in UTF-8 bytes, as rust-analyzer's line index does:
//! the resolved type cache and the data flows alike. The two agree only where
//! the text before a position on its line is ASCII, so enrichment converts
//! each position it looks up to bytes, and each data flow position it copies
//! into the IR to characters. Each conversion reads the position's own line,
//! whatever precedes it there.
//!
//! A byte order mark is the one text the two count differently in kind:
//! `syn` drops it before it parses, so its first line starts after the mark,
//! while rust-analyzer keeps its three bytes on the first line.

/// The byte order mark `syn` drops and rust-analyzer keeps.
const BYTE_ORDER_MARK: char = '\u{feff}';

/// The lines of the text a syntax tree was parsed from, as `syn` reads them.
pub(super) struct SourceColumns<'a> {
    /// Each line's text; the first starts after any byte order mark.
    lines: Box<[&'a str]>,
    /// The bytes rust-analyzer counts on the first line before the text
    /// `syn` reads: the byte order mark when the source has one.
    first_line_offset: usize,
}

impl<'a> SourceColumns<'a> {
    /// Split `source`, the text the tree was parsed from, into its lines.
    pub(super) fn of(source: &'a str) -> Self {
        let (text, first_line_offset) = match source.strip_prefix(BYTE_ORDER_MARK) {
            Some(rest) => (rest, BYTE_ORDER_MARK.len_utf8()),
            None => (source, 0),
        };
        Self {
            lines: text.split('\n').collect(),
            first_line_offset,
        }
    }

    /// The UTF-8 byte column of the character column `column` on the 1-based
    /// `line`. `None` for a position outside the text.
    pub(super) fn byte_column(&self, line: usize, column: usize) -> Option<usize> {
        let (text, offset) = self.line(line)?;
        let within = text
            .char_indices()
            .map(|(index, _)| index)
            .chain(std::iter::once(text.len()))
            .nth(column)?;
        offset.checked_add(within)
    }

    /// The character column of the UTF-8 byte column `column` on the 1-based
    /// `line`. `None` for a position outside the text, or one inside a
    /// character or the byte order mark.
    pub(super) fn char_column(&self, line: usize, column: usize) -> Option<usize> {
        let (text, offset) = self.line(line)?;
        let within = column.checked_sub(offset)?;
        Some(text.get(..within)?.chars().count())
    }

    /// The text `syn` reads on the 1-based `line`, and the bytes
    /// rust-analyzer counts on that line before it.
    fn line(&self, line: usize) -> Option<(&'a str, usize)> {
        let text = self.lines.get(line.checked_sub(1)?)?;
        let offset = match line {
            1 => self.first_line_offset,
            _ => 0,
        };
        Some((text, offset))
    }
}
