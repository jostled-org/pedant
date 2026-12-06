//! Shell here-documents: text the shell hands a command, not shell syntax.
//!
//! A quote inside a body opens no string, so the scan must step over each body
//! whole. The body itself is literal text, like a Go raw string or a Python
//! triple-quoted string, so it is recorded as one literal where its operator
//! stands.

use super::literal::{Lines, Literal, char_at};

/// A here-document whose operator the scan has passed. Its body starts on the
/// line after the one that holds the operator.
pub(super) struct PendingHeredoc {
    /// The word whose line ends the body.
    delimiter: Box<str>,
    /// `<<-`: leading tabs are stripped from each body line and the delimiter
    /// line.
    strips_tabs: bool,
    /// The 1-based line and byte column of the `<<` operator.
    line: usize,
    column: usize,
}

/// Read the operator whose `<<` starts at `position`.
///
/// Returns the here-document it opens, if any, and the byte where the scan
/// resumes. A `<<<` here-string and a `<<` with no word open none.
pub(super) fn read_operator(
    source: &str,
    position: usize,
    lines: &Lines,
) -> (Option<PendingHeredoc>, usize) {
    let bytes = source.as_bytes();
    let mut cursor = position + 2;
    if bytes.get(cursor) == Some(&b'<') {
        return (None, cursor + 1);
    }
    let strips_tabs = bytes.get(cursor) == Some(&b'-');
    cursor += usize::from(strips_tabs);
    while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
        cursor += 1;
    }
    let (delimiter, end) = read_word(source, cursor);
    let (line, column) = lines.location(position);
    let heredoc = (!delimiter.is_empty()).then(|| PendingHeredoc {
        delimiter: delimiter.into_boxed_str(),
        strips_tabs,
        line,
        column,
    });
    (heredoc, end)
}

/// The delimiter word at `start` after quote removal, and the byte after it.
///
/// `'EOF'`, `"EOF"`, `E"OF"` and `\EOF` all name the delimiter `EOF`.
fn read_word(source: &str, start: usize) -> (String, usize) {
    let mut word = String::new();
    let mut cursor = start;
    while let Some(character) = char_at(source, cursor) {
        match character {
            '\'' | '"' => cursor = read_quoted_part(source, cursor, character, &mut word),
            '\\' => {
                cursor += 1;
                let escaped = char_at(source, cursor);
                word.extend(escaped);
                cursor += escaped.map_or(0, char::len_utf8);
            }
            _ if character.is_whitespace() || ";|&<>()".contains(character) => break,
            other => {
                word.push(other);
                cursor += other.len_utf8();
            }
        }
    }
    (word, cursor)
}

/// Append the text of the quoted part of a word that opens at `start`, and
/// return the byte after its closing quote.
fn read_quoted_part(source: &str, start: usize, quote: char, word: &mut String) -> usize {
    let mut cursor = start + 1;
    while let Some(character) = char_at(source, cursor) {
        cursor += character.len_utf8();
        match character == quote {
            true => return cursor,
            false => word.push(character),
        }
    }
    cursor
}

/// Step over the bodies of every pending here-document, in the order their
/// operators appeared, starting at `body_start`, the first byte of a line.
///
/// Each body found is recorded as one literal at its operator. A body whose
/// delimiter line never comes is not a here-document: `$((1 << 2))` is a
/// shift. Its lines stay shell syntax, so it is dropped without consuming any.
///
/// Returns the byte after the last delimiter line consumed, with every newline
/// before it counted.
pub(super) fn read_bodies(
    source: &str,
    body_start: usize,
    pending: &mut Vec<PendingHeredoc>,
    lines: &mut Lines,
    results: &mut Vec<Literal>,
) -> usize {
    let mut end = body_start;
    for heredoc in pending.drain(..) {
        let Some((body, after)) = read_body(source, end, &heredoc) else {
            continue;
        };
        results.extend(
            (!body.is_empty()).then(|| (body.into_boxed_str(), heredoc.line, heredoc.column)),
        );
        end = after;
    }
    source
        .bytes()
        .enumerate()
        .take(end)
        .skip(body_start)
        .filter(|&(_, byte)| byte == b'\n')
        .for_each(|(position, _)| lines.newline_at(position));
    end
}

/// The body of `heredoc` that starts at `start`, and the byte after its
/// delimiter line; `None` when no line ends it.
fn read_body(source: &str, start: usize, heredoc: &PendingHeredoc) -> Option<(String, usize)> {
    let mut body: Vec<&str> = Vec::new();
    let mut offset = start;
    for raw in source.get(start..)?.split_inclusive('\n') {
        offset += raw.len();
        let text = raw.strip_suffix('\n').unwrap_or(raw);
        let text = match heredoc.strips_tabs {
            true => text.trim_start_matches('\t'),
            false => text,
        };
        if text == &*heredoc.delimiter {
            return Some((body.join("\n"), offset));
        }
        body.push(text);
    }
    None
}
