//! C-family and Go string literal scanners.

use super::literal::{Escapes, Interpolation, Lines, Literal, LiteralForm, record_literal};
use super::quoted::skip_to_eol;

fn skip_block_comment(bytes: &[u8], start: usize, lines: &mut Lines) -> usize {
    let mut position = start;
    while position + 1 < bytes.len() {
        match bytes[position] {
            b'\n' => {
                lines.newline_at(position);
                position += 1;
            }
            b'*' if bytes[position + 1] == b'/' => return position + 2,
            _ => position += 1,
        }
    }
    bytes.len()
}

fn skip_rune_literal(bytes: &[u8], start: usize) -> usize {
    let mut position = start + 1;
    while position < bytes.len() {
        match bytes[position] {
            b'\'' => return position + 1,
            b'\\' if position + 1 < bytes.len() => position += 2,
            b'\n' => return position,
            _ => position += 1,
        }
    }
    position
}

fn try_skip_comment(bytes: &[u8], position: usize, lines: &mut Lines) -> Option<usize> {
    match bytes.get(position + 1)? {
        b'/' => Some(skip_to_eol(bytes, position)),
        b'*' => Some(skip_block_comment(bytes, position + 2, lines)),
        _ => None,
    }
}

/// The literal rules one C-family language adds to the shared quoted forms.
struct CFamilyDialect {
    /// The form a backtick opens.
    backtick: LiteralForm,
    /// Whether `'` opens a rune literal rather than a string.
    skips_runes: bool,
}

/// JavaScript: a backtick opens a template that escapes, interpolates, and
/// spans lines.
const JAVASCRIPT: CFamilyDialect = CFamilyDialect {
    backtick: LiteralForm {
        quote: b'`',
        width: 1,
        escapes: Escapes::All,
        interpolation: Interpolation::Braces,
        spans_lines: true,
    },
    skips_runes: false,
};

/// Go: a backtick opens a raw string that spans lines and escapes nothing, and
/// `'` opens a rune.
const GO: CFamilyDialect = CFamilyDialect {
    backtick: LiteralForm {
        quote: b'`',
        width: 1,
        escapes: Escapes::None,
        interpolation: Interpolation::None,
        spans_lines: true,
    },
    skips_runes: true,
};

pub(crate) fn scan_js_string_literals(source: &str) -> Box<[Literal]> {
    scan_c_family_literals(source, &JAVASCRIPT)
}

pub(crate) fn scan_go_string_literals(source: &str) -> Box<[Literal]> {
    scan_c_family_literals(source, &GO)
}

fn scan_c_family_literals(source: &str, dialect: &CFamilyDialect) -> Box<[Literal]> {
    let mut results = Vec::new();
    let bytes = source.as_bytes();
    let mut position = 0;
    let mut lines = Lines::new();

    while position < bytes.len() {
        match bytes[position] {
            b'\n' => {
                lines.newline_at(position);
                position += 1;
            }
            b'/' => {
                position = try_skip_comment(bytes, position, &mut lines).unwrap_or(position + 1);
            }
            b'\'' if dialect.skips_runes => position = skip_rune_literal(bytes, position),
            quote @ (b'"' | b'\'') => {
                let form = LiteralForm::escaped_line(quote);
                position = record_literal(source, position, form, &mut lines, &mut results);
            }
            b'`' => {
                position =
                    record_literal(source, position, dialect.backtick, &mut lines, &mut results);
            }
            _ => position += 1,
        }
    }
    results.into_boxed_slice()
}
