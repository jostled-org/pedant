//! Quoted-string scanning shared by Python and shell analysis.

use super::heredoc::{read_bodies, read_operator};
use super::literal::{
    Escapes, Interpolation, Lines, Literal, LiteralForm, record_literal, skip_escape,
};

/// The quoting rules a scan cannot read from the bytes alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QuotedDialect {
    /// Any unquoted `#` ends the line, and `'''` or `"""` opens a string that
    /// may span lines.
    Python,
    /// `#` opens a comment only at the start of a word. Every quoted string may
    /// span lines, a backslash outside quotes escapes the next character, and
    /// `<<` opens a here-document whose body is not shell syntax.
    Shell,
}

/// The characters a backslash escapes inside a shell `"..."`.
const SHELL_DOUBLE_QUOTE_ESCAPES: &[char] = &['$', '`', '"', '\\', '\n'];

fn opens_comment(bytes: &[u8], position: usize, dialect: QuotedDialect) -> bool {
    match (dialect, position) {
        (QuotedDialect::Python, _) | (QuotedDialect::Shell, 0) => true,
        (QuotedDialect::Shell, _) => matches!(
            bytes[position - 1],
            b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'('
        ),
    }
}

/// The form of the literal whose quote sits at `position`.
fn literal_form(bytes: &[u8], position: usize, dialect: QuotedDialect) -> LiteralForm {
    match dialect {
        QuotedDialect::Python => python_form(bytes, position),
        QuotedDialect::Shell => shell_form(bytes, position),
    }
}

/// A Python string: a tripled quote opens one that spans lines.
fn python_form(bytes: &[u8], position: usize) -> LiteralForm {
    let quote = bytes[position];
    let tripled = LiteralForm {
        quote,
        width: 3,
        escapes: Escapes::All,
        interpolation: Interpolation::None,
        spans_lines: true,
    };
    match tripled.delimits_at(bytes, position) {
        true => tripled,
        false => LiteralForm::escaped_line(quote),
    }
}

/// A shell string, which may span lines. `'...'` escapes nothing, `$'...'` is
/// ANSI-C quoting and escapes anything, and `"..."` escapes only the characters
/// the shell gives a backslash meaning there.
fn shell_form(bytes: &[u8], position: usize) -> LiteralForm {
    let quote = bytes[position];
    let before = position.checked_sub(1).and_then(|index| bytes.get(index));
    let escapes = match (quote, before) {
        (b'"', _) => Escapes::Only(SHELL_DOUBLE_QUOTE_ESCAPES),
        (_, Some(b'$')) => Escapes::All,
        _ => Escapes::None,
    };
    LiteralForm {
        quote,
        width: 1,
        escapes,
        interpolation: Interpolation::None,
        spans_lines: true,
    }
}

pub(crate) fn scan_string_literals(source: &str, dialect: QuotedDialect) -> Box<[Literal]> {
    let mut results = Vec::new();
    let bytes = source.as_bytes();
    let mut position = 0;
    let mut lines = Lines::new();
    let mut heredocs = Vec::new();
    let shell = dialect == QuotedDialect::Shell;

    while position < bytes.len() {
        match bytes[position] {
            b'\n' => {
                lines.newline_at(position);
                position = read_bodies(
                    source,
                    position + 1,
                    &mut heredocs,
                    &mut lines,
                    &mut results,
                );
            }
            b'#' if opens_comment(bytes, position, dialect) => {
                position = skip_to_eol(bytes, position);
            }
            b'\\' if shell => position = skip_escape(source, position, &mut lines),
            b'<' if shell && bytes.get(position + 1) == Some(&b'<') => {
                let (heredoc, end) = read_operator(source, position, &lines);
                heredocs.extend(heredoc);
                position = end;
            }
            b'\'' | b'"' => {
                let form = literal_form(bytes, position, dialect);
                position = record_literal(source, position, form, &mut lines, &mut results);
            }
            _ => position += 1,
        }
    }
    results.into_boxed_slice()
}

pub(super) fn skip_to_eol(bytes: &[u8], start: usize) -> usize {
    let mut position = start;
    while position < bytes.len() && bytes[position] != b'\n' {
        position += 1;
    }
    position
}
