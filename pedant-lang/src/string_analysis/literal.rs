//! The one reader every quoted-literal form goes through.
//!
//! Each language scanner finds where a literal opens and names its form. This
//! module reads the literal's text as the source holds it, keeps the scan's
//! line count across the newlines the literal spans, and records the literal
//! at the line and column where it opens.

/// One literal the scan found: its text, and the 1-based line and byte column
/// where it opens.
pub(super) type Literal = (Box<str>, usize, usize);

/// The line a scan is on and the byte where that line starts.
pub(super) struct Lines {
    line: usize,
    start: usize,
}

impl Lines {
    /// The position of a scan that starts at the first byte of a source.
    pub(super) fn new() -> Self {
        Self { line: 1, start: 0 }
    }

    /// Count the newline at byte `position`: the next line starts after it.
    pub(super) fn newline_at(&mut self, position: usize) {
        self.line += 1;
        self.start = position + 1;
    }

    /// The 1-based line and byte column of `position` on the current line.
    pub(super) fn location(&self, position: usize) -> (usize, usize) {
        (self.line, position - self.start + 1)
    }
}

/// Which characters a backslash escapes inside one literal form.
#[derive(Clone, Copy)]
pub(super) enum Escapes {
    /// A backslash is an ordinary character: a Go raw string, a shell `'...'`.
    None,
    /// A backslash escapes whatever character follows it.
    All,
    /// A backslash escapes only these characters and is ordinary before any
    /// other: a shell `"..."` escapes `$`, backtick, `"`, `\` and newline.
    Only(&'static [char]),
}

impl Escapes {
    /// Whether a backslash escapes `next`, the character after it (`None` at
    /// the end of the source).
    fn applies_to(self, next: Option<char>) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Only(escaped) => next.is_some_and(|character| escaped.contains(&character)),
        }
    }
}

/// What opens a substitution inside one literal form, whose text the literal
/// excludes.
#[derive(Clone, Copy)]
pub(super) enum Interpolation {
    /// Nothing does: every character is the literal's own.
    None,
    /// `${` opens an expression that runs to its matching `}`: a JavaScript
    /// template.
    Braces,
    /// A run of this many `$` opens an expression when `{` follows it and a
    /// name when a letter or `_` follows it: a Kotlin string, where a
    /// multi-dollar string sets the run. A shorter run is literal text.
    Dollars(usize),
}

/// The lexical rules of one quoted-literal form.
#[derive(Clone, Copy)]
pub(super) struct LiteralForm {
    /// The delimiter byte that opens and closes the literal.
    pub(super) quote: u8,
    /// How many delimiter bytes open and close it: 3 for a Python
    /// triple-quoted string, else 1.
    pub(super) width: usize,
    /// Which characters a backslash escapes.
    pub(super) escapes: Escapes,
    /// What opens a substitution the literal's text excludes.
    pub(super) interpolation: Interpolation,
    /// Whether an unescaped newline belongs to the literal. Where it does not,
    /// the newline leaves the literal unterminated.
    pub(super) spans_lines: bool,
}

impl LiteralForm {
    /// A one-line literal with backslash escapes and no interpolation.
    pub(super) const fn escaped_line(quote: u8) -> Self {
        Self {
            quote,
            width: 1,
            escapes: Escapes::All,
            interpolation: Interpolation::None,
            spans_lines: false,
        }
    }

    /// Whether this form's delimiter, opening or closing, starts at `position`.
    pub(super) fn delimits_at(self, bytes: &[u8], position: usize) -> bool {
        bytes
            .get(position..position + self.width)
            .is_some_and(|run| run.iter().all(|&byte| byte == self.quote))
    }
}

/// Read the literal of `form` that opens at `position`, record it at the line
/// and column where it opens, and return the byte after it.
///
/// An empty or unterminated literal records nothing.
pub(super) fn record_literal(
    source: &str,
    position: usize,
    form: LiteralForm,
    lines: &mut Lines,
    results: &mut Vec<Literal>,
) -> usize {
    record_prefixed_literal(source, position, position, form, lines, results)
}

/// Read the literal of `form` whose delimiter sits at `quote`, and record it
/// where its prefix opens at `opens`: a Kotlin multi-dollar string starts at
/// its first `$`, ahead of its quote.
pub(super) fn record_prefixed_literal(
    source: &str,
    opens: usize,
    quote: usize,
    form: LiteralForm,
    lines: &mut Lines,
    results: &mut Vec<Literal>,
) -> usize {
    let (line, column) = lines.location(opens);
    let (content, end) = read_literal(source, quote, form, lines);
    results.extend(content.map(|value| (value, line, column)));
    end
}

/// The text of the literal that opens at `start`, and the byte after it.
///
/// The text is read one character at a time, so a multi-byte character reads
/// back as itself. An escape drops the backslash and the whole character after
/// it; a backslash the form does not treat as an escape is kept as text.
fn read_literal(
    source: &str,
    start: usize,
    form: LiteralForm,
    lines: &mut Lines,
) -> (Option<Box<str>>, usize) {
    let bytes = source.as_bytes();
    let mut cursor = start + form.width;
    let mut literal = String::new();
    while let Some(character) = char_at(source, cursor) {
        match character {
            '\\' if form.escapes.applies_to(char_at(source, cursor + 1)) => {
                cursor = skip_escape(source, cursor, lines);
            }
            '\n' if !form.spans_lines => return (None, cursor),
            '\n' => {
                lines.newline_at(cursor);
                literal.push('\n');
                cursor += 1;
            }
            // No form is delimited by `$`, so this arm never hides a close.
            '$' => cursor = read_dollar(source, cursor, form.interpolation, lines, &mut literal),
            _ if form.delimits_at(bytes, cursor) => {
                let content = (!literal.is_empty()).then(|| literal.into_boxed_str());
                return (content, cursor + form.width);
            }
            other => {
                literal.push(other);
                cursor += other.len_utf8();
            }
        }
    }
    (None, cursor)
}

/// The byte after the run of `$` at `dollar`, and after the substitution its
/// last signs open, if they open one. Every other sign is text.
///
/// The run is counted once, so a long run that opens nothing is read once.
fn read_dollar(
    source: &str,
    dollar: usize,
    interpolation: Interpolation,
    lines: &mut Lines,
    literal: &mut String,
) -> usize {
    let signs = source.as_bytes()[dollar..]
        .iter()
        .take_while(|&&byte| byte == b'$')
        .count();
    let after = dollar + signs;
    let needed = match interpolation {
        Interpolation::None => usize::MAX,
        Interpolation::Braces => 1,
        Interpolation::Dollars(run) => run,
    };
    let substitution = (signs >= needed)
        .then(|| substitution_after(source, after, interpolation))
        .flatten();
    let text = signs - substitution.map_or(0, |_| needed);
    literal.extend(std::iter::repeat_n('$', text));
    match substitution {
        Some(substitution) => skip_substitution(source, substitution, lines),
        None => after,
    }
}

/// The character that starts at byte `position`, if one does.
pub(super) fn char_at(source: &str, position: usize) -> Option<char> {
    source.get(position..)?.chars().next()
}

/// The byte after the escape whose backslash sits at `backslash`.
///
/// An escaped newline continues the literal on the next line, so it is counted.
pub(super) fn skip_escape(source: &str, backslash: usize, lines: &mut Lines) -> usize {
    let escaped = backslash + 1;
    match char_at(source, escaped) {
        Some('\n') => {
            lines.newline_at(escaped);
            escaped + 1
        }
        Some(character) => escaped + character.len_utf8(),
        None => escaped,
    }
}

/// One substitution a literal holds: an expression in braces, or a bare name.
#[derive(Clone, Copy)]
enum Substitution {
    /// `${`: the expression's first byte.
    Expression(usize),
    /// `$name`: the name's first byte.
    Name(usize),
}

/// The substitution that a long enough run of `$` opens when it ends before
/// `after`, if what stands there lets it.
fn substitution_after(
    source: &str,
    after: usize,
    interpolation: Interpolation,
) -> Option<Substitution> {
    match (interpolation, char_at(source, after)?) {
        (Interpolation::None, _) => None,
        (_, '{') => Some(Substitution::Expression(after + 1)),
        (Interpolation::Dollars(_), next) if next.is_alphabetic() || next == '_' => {
            Some(Substitution::Name(after))
        }
        _ => None,
    }
}

/// The byte after one substitution.
fn skip_substitution(source: &str, substitution: Substitution, lines: &mut Lines) -> usize {
    match substitution {
        Substitution::Expression(start) => skip_interpolation(source.as_bytes(), start, lines),
        Substitution::Name(start) => source[start..]
            .char_indices()
            .find(|&(_, character)| !(character.is_alphanumeric() || character == '_'))
            .map_or(source.len(), |(offset, _)| start + offset),
    }
}

/// The byte after the `}` that closes an interpolation opened before `start`.
fn skip_interpolation(bytes: &[u8], start: usize, lines: &mut Lines) -> usize {
    let mut cursor = start;
    let mut depth = 1u32;
    while cursor < bytes.len() && depth > 0 {
        match bytes[cursor] {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'\n' => lines.newline_at(cursor),
            _ => {}
        }
        cursor += 1;
    }
    cursor
}
