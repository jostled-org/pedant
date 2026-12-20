//! Kotlin string literals: their literal parts, never their substitutions.
//!
//! One scan serves both Kotlin tiers, as the other languages' literal scans
//! do, so a template reads the same whether or not a tree stood behind it.

use super::literal::{
    Escapes, Interpolation, Lines, Literal, LiteralForm, record_prefixed_literal,
};
use super::quoted::skip_to_eol;
use std::ops::Range;

/// A `"…"` string of a `$`-run this long: one line, escapes, substitutions.
const fn line_string(dollars: usize) -> LiteralForm {
    LiteralForm {
        quote: b'"',
        width: 1,
        escapes: Escapes::All,
        interpolation: Interpolation::Dollars(dollars),
        spans_lines: false,
    }
}

/// A `"""…"""` raw string of a `$`-run this long: it spans lines and escapes
/// nothing, but still substitutes.
const fn raw_string(dollars: usize) -> LiteralForm {
    LiteralForm {
        quote: b'"',
        width: 3,
        escapes: Escapes::None,
        interpolation: Interpolation::Dollars(dollars),
        spans_lines: true,
    }
}

/// What one pass over a Kotlin source finds: its string literals, and the
/// byte spans that are not code.
struct Scan {
    literals: Vec<Literal>,
    /// Comments, strings, character literals, and quoted names, in order, each
    /// with the character that stands for it in the code view.
    hidden: Vec<(Range<usize>, char)>,
}

/// Every string literal in a Kotlin source, at the line and column it opens.
pub(crate) fn scan_kotlin_string_literals(source: &str) -> Box<[Literal]> {
    scan(source).literals.into_boxed_slice()
}

/// What stands for a comment or a literal in the code view: nothing.
const BLANK: char = ' ';

/// What stands for a quoted name in the code view: a name that holds no
/// keyword or punctuation of its own.
const PLAIN_NAME: char = '_';

/// `source` with every comment, string, and character literal blanked to
/// spaces, and every quoted name written as underscores, since it is still a
/// name. Newlines stay, so each line of code keeps its line.
///
/// A line scan that must not read a declaration out of a comment or a string
/// reads this view; it shares the one lexer the literal scan uses.
pub(crate) fn kotlin_code_view(source: &str) -> String {
    let hidden = scan(source).hidden;
    let mut spans = hidden.iter().peekable();
    source
        .char_indices()
        .map(|(at, character)| {
            while spans.next_if(|(span, _)| span.end <= at).is_some() {}
            match spans.peek() {
                Some((span, stand_in)) if span.start <= at && character != '\n' => *stand_in,
                _ => character,
            }
        })
        .collect()
}

/// One pass over `source`: its literals and its spans that are not code.
fn scan(source: &str) -> Scan {
    let bytes = source.as_bytes();
    let mut literals = Vec::new();
    let mut hidden = Vec::new();
    let mut lines = Lines::new();
    let mut position = 0;
    while position < bytes.len() {
        let (next, stand_in) = match (bytes[position], bytes.get(position + 1)) {
            (b'\n', _) => {
                lines.newline_at(position);
                (position + 1, None)
            }
            (b'/', Some(b'/')) => (skip_to_eol(bytes, position), Some(BLANK)),
            (b'/', Some(b'*')) => (
                skip_block_comment(bytes, position + 2, &mut lines),
                Some(BLANK),
            ),
            (b'\'', _) => (skip_character(bytes, position), Some(BLANK)),
            (b'`', _) => (skip_quoted_name(bytes, position), Some(PLAIN_NAME)),
            (b'$' | b'"', _) => {
                let (next, is_string) = string_at(source, position, &mut lines, &mut literals);
                (next, is_string.then_some(BLANK))
            }
            _ => (position + 1, None),
        };
        if let Some(stand_in) = stand_in {
            hidden.push((position..next, stand_in));
        }
        position = next;
    }
    Scan { literals, hidden }
}

/// Read the string a `$`-run or a quote at `opens` starts, if one does, and
/// return the byte after what was read, and whether it was a string.
///
/// A multi-dollar string states its run before its quote, and the run sets
/// how many `$` open a substitution inside it. A `$` with no quote after its
/// run is ordinary code.
fn string_at(
    source: &str,
    opens: usize,
    lines: &mut Lines,
    results: &mut Vec<Literal>,
) -> (usize, bool) {
    let bytes = source.as_bytes();
    let dollars = bytes[opens..]
        .iter()
        .take_while(|&&byte| byte == b'$')
        .count();
    let quote = opens + dollars;
    if bytes.get(quote) != Some(&b'"') {
        return (quote.max(opens + 1), false);
    }
    let run = dollars.max(1);
    let raw = raw_string(run);
    match raw.delimits_at(bytes, quote) {
        true => {
            let end = record_prefixed_literal(source, opens, quote, raw, lines, results);
            // A raw string may close on more than three quotes; the extra
            // ones are its own text, and none of them opens a string.
            let extra = bytes[end.min(bytes.len())..]
                .iter()
                .take_while(|&&byte| byte == b'"')
                .count();
            (end + extra, true)
        }
        false => (
            record_prefixed_literal(source, opens, quote, line_string(run), lines, results),
            true,
        ),
    }
}

/// The byte after a block comment whose body starts at `start`. Kotlin block
/// comments nest, so each `/*` inside needs its own `*/`.
fn skip_block_comment(bytes: &[u8], start: usize, lines: &mut Lines) -> usize {
    let mut depth = 1u32;
    let mut position = start;
    while position < bytes.len() && depth > 0 {
        position = match (bytes[position], bytes.get(position + 1)) {
            (b'\n', _) => {
                lines.newline_at(position);
                position + 1
            }
            (b'/', Some(b'*')) => {
                depth += 1;
                position + 2
            }
            (b'*', Some(b'/')) => {
                depth -= 1;
                position + 2
            }
            _ => position + 1,
        };
    }
    position
}

/// The byte after a character literal: `'a'`, `'\''`, `'"'`.
fn skip_character(bytes: &[u8], start: usize) -> usize {
    let mut position = start + 1;
    while position < bytes.len() {
        match bytes[position] {
            b'\'' => return position + 1,
            b'\\' => position += 2,
            b'\n' => return position,
            _ => position += 1,
        }
    }
    position
}

/// The byte after a backtick-quoted name, which may hold a quote of its own.
fn skip_quoted_name(bytes: &[u8], start: usize) -> usize {
    bytes[start + 1..]
        .iter()
        .position(|&byte| byte == b'`' || byte == b'\n')
        .map_or(bytes.len(), |offset| {
            let at = start + 1 + offset;
            at + usize::from(bytes[at] == b'`')
        })
}
