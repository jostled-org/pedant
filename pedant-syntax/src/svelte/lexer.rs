//! A JavaScript lexical scan of the code in a markup tag.
//!
//! The Svelte grammar finds where a tag ends with a scan that knows strings,
//! template literals, and comments, but not regular expressions. This scan
//! knows all four, and tells a regular expression from a division by the token
//! before the `/`. The grammar view and the splits both read code through it,
//! so they agree on what is code and what is literal text.

use std::ops::Range;

/// What one token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// An identifier, a keyword, or a number.
    Word,
    /// A quoted string, or a piece of a template literal's text.
    Literal,
    /// A regular expression literal, its flags included.
    Regex,
    /// `(`, `[`, or `{`.
    Open,
    /// `)`, `]`, or `}` that closes an open bracket.
    Close,
    /// A `}` with no open bracket: the end of the tag that holds the code.
    Stray,
    /// Any other punctuator byte.
    Punct,
}

/// One token, and the bracket depth around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Token {
    pub(super) kind: Kind,
    /// The bytes it covers, in the text the scan was given.
    pub(super) span: Range<usize>,
    /// How many brackets enclose it. A bracket pair at the top level has
    /// depth 0 at both ends.
    pub(super) depth: usize,
}

/// Keywords after which a `/` starts a regular expression.
const REGEX_KEYWORDS: [&str; 15] = [
    "await",
    "case",
    "delete",
    "do",
    "else",
    "if",
    "in",
    "instanceof",
    "new",
    "of",
    "return",
    "throw",
    "typeof",
    "void",
    "yield",
];

/// Every token of `code`.
pub(super) fn tokens(code: &str) -> Vec<Token> {
    Lexer::new(code, 0).collect()
}

/// The tokens of the tag body that starts at byte `start` of `source`, and the
/// offset of the `}` that ends it, when one does.
///
/// `scanned` goes from tag to tag of one `source`, in order.
pub(super) fn tag(
    source: &str,
    start: usize,
    scanned: &mut Scanned,
) -> (Vec<Token>, Option<usize>) {
    let mut lexer = Lexer::new(source, start);
    lexer.scanned = *scanned;
    let mut end = None;
    let found = lexer
        .by_ref()
        .take_while(|token| {
            end = (token.kind == Kind::Stray).then_some(token.span.start);
            end.is_none()
        })
        .collect();
    *scanned = lexer.scanned;
    (found, end)
}

/// What the scans for a regular expression have found in one text.
///
/// A scan that finds no end has read past the tag it is in, so the tags after
/// it would each read the same bytes again.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Scanned {
    /// No `/` before this byte closes a regular expression that starts before
    /// it: a scan came this far and met a bracket or the end of the line.
    clear_to: usize,
    /// The end of the last line a scan read whole and found no end in.
    failed_to: usize,
}

/// The text of `token` in the `code` it was scanned from.
pub(super) fn text<'code>(code: &'code str, token: &Token) -> &'code str {
    code.get(token.span.clone()).unwrap_or("")
}

struct Lexer<'code> {
    code: &'code str,
    bytes: &'code [u8],
    at: usize,
    depth: usize,
    /// The depth outside each open `${`, innermost last.
    substitutions: Vec<usize>,
    /// The lowest depth the token being read has reached.
    low: usize,
    regex_allowed: bool,
    /// Whether the last token was a `.`, after which a keyword is a
    /// property name.
    after_dot: bool,
    scanned: Scanned,
}

impl<'code> Lexer<'code> {
    fn new(code: &'code str, at: usize) -> Self {
        Self {
            code,
            bytes: code.as_bytes(),
            at,
            depth: 0,
            substitutions: Vec::new(),
            low: 0,
            regex_allowed: true,
            after_dot: false,
            scanned: Scanned::default(),
        }
    }

    fn peek(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.at + offset).copied()
    }

    /// Step past whitespace and comments, which no token holds.
    fn skip_trivia(&mut self) {
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(byte), _) if byte.is_ascii_whitespace() => self.at += 1,
                (Some(b'/'), Some(b'/')) => self.skip_until(b"\n", 0),
                (Some(b'/'), Some(b'*')) => self.skip_until(b"*/", 2),
                _ => return,
            }
        }
    }

    /// Advance past the next `end` at or after `from` bytes ahead, or to the
    /// end of the code.
    fn skip_until(&mut self, end: &[u8], from: usize) {
        let rest = self.bytes.get(self.at + from..).unwrap_or(&[]);
        let found = rest.windows(end.len()).position(|window| window == end);
        self.at = found.map_or(self.bytes.len(), |index| self.at + from + index + end.len());
    }

    /// Read the token at the current byte, and the depth around it.
    fn read(&mut self, byte: u8) -> (Kind, usize) {
        self.low = self.depth;
        let kind = match byte {
            b'\'' | b'"' => self.string(byte),
            b'`' => self.template_text(1),
            b'/' if self.regex_allowed && self.regex() => Kind::Regex,
            b'(' | b'[' | b'{' => {
                self.at += 1;
                self.depth += 1;
                Kind::Open
            }
            b')' | b']' | b'}' => self.close(byte),
            byte if is_word_byte(byte) => self.word(),
            _ => {
                self.at += 1;
                Kind::Punct
            }
        };
        (kind, self.low.min(self.depth))
    }

    /// A quoted string, to its closing quote.
    fn string(&mut self, quote: u8) -> Kind {
        self.at += 1;
        while let Some(byte) = self.peek(0) {
            self.at += match byte {
                b'\\' => 2,
                _ => 1,
            };
            if byte == quote {
                return Kind::Literal;
            }
        }
        Kind::Literal
    }

    /// Template text from `skip` bytes ahead, to its closing backtick or to a
    /// `${` that opens a substitution.
    fn template_text(&mut self, skip: usize) -> Kind {
        self.at += skip;
        while let Some(byte) = self.peek(0) {
            match (byte, self.peek(1)) {
                (b'\\', _) => self.at += 2,
                (b'`', _) => {
                    self.at += 1;
                    return Kind::Literal;
                }
                (b'$', Some(b'{')) => {
                    self.at += 2;
                    self.substitutions.push(self.depth);
                    self.depth += 1;
                    return Kind::Literal;
                }
                _ => self.at += 1,
            }
        }
        Kind::Literal
    }

    /// A closing bracket: the end of a substitution, a bracket pair, or the
    /// tag.
    fn close(&mut self, byte: u8) -> Kind {
        let Some(outside) = self.depth.checked_sub(1) else {
            self.at += 1;
            return Kind::Stray;
        };
        self.depth = outside;
        self.low = outside;
        if byte == b'}' && self.substitutions.last() == Some(&outside) {
            self.substitutions.pop();
            return self.template_text(1);
        }
        self.at += 1;
        Kind::Close
    }

    /// A regular expression from the `/` at the current byte, to the `/` that
    /// closes it outside any `[…]` class. Its flags read as the word after it.
    /// None goes past the end of its line.
    ///
    /// Every scan of one line stands in the same state after the same bracket.
    /// So once one scan has found no end, a later one finds none either, unless
    /// it does before its first bracket, and each byte is read a few times at
    /// most.
    fn regex(&mut self) -> bool {
        if self.at < self.scanned.clear_to {
            return false;
        }
        let failed_before = self.at < self.scanned.failed_to;
        let mut at = self.at + 1;
        let mut bracket = None;
        while let Some(byte) = self.bytes.get(at).copied() {
            match byte {
                b'\n' => break,
                b'\\' if self.bytes.get(at + 1) != Some(&b'\n') => at += 1,
                b'[' | b']' if failed_before => break,
                b'[' | b']' => bracket = Some((bracket.map_or(at, |(first, _)| first), byte)),
                b'/' if !matches!(bracket, Some((_, b'['))) => {
                    self.at = at + 1;
                    return true;
                }
                _ => {}
            }
            at += 1;
        }
        self.scanned = Scanned {
            clear_to: bracket.map_or(at, |(first, _)| first),
            failed_to: self.scanned.failed_to.max(at),
        };
        false
    }

    fn word(&mut self) -> Kind {
        while self.peek(0).is_some_and(is_word_byte) {
            self.at += 1;
        }
        Kind::Word
    }

    /// Whether a `/` after `token` starts a regular expression rather than a
    /// division.
    fn allows_regex_after(&self, token: &Token) -> bool {
        let token_text = text(self.code, token);
        match token.kind {
            Kind::Word => !self.after_dot && REGEX_KEYWORDS.contains(&token_text),
            Kind::Literal => token_text.ends_with("${"),
            Kind::Open | Kind::Stray => true,
            Kind::Regex | Kind::Close => false,
            // Before an operand a `!` negates it. After one it is TypeScript's
            // assertion that the operand is not null, and the operand has ended.
            // As for any `/` there, the `)` of an `if (…)` reads as an operand.
            Kind::Punct if token_text == "!" => self.regex_allowed,
            Kind::Punct => !self.ends_increment(token),
        }
    }

    /// Whether a `+` or `-` is the second of a `++` or `--`, after which an
    /// operand has ended.
    fn ends_increment(&self, token: &Token) -> bool {
        let byte = self.bytes.get(token.span.start).copied();
        let before = token
            .span
            .start
            .checked_sub(1)
            .and_then(|index| self.bytes.get(index).copied());
        matches!(byte, Some(b'+' | b'-')) && before == byte
    }
}

impl Iterator for Lexer<'_> {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        self.skip_trivia();
        let start = self.at;
        let byte = self.peek(0)?;
        let (kind, depth) = self.read(byte);
        let token = Token {
            kind,
            span: start..self.at.min(self.bytes.len()),
            depth,
        };
        self.regex_allowed = self.allows_regex_after(&token);
        self.after_dot = token.kind == Kind::Punct && text(self.code, &token) == ".";
        Some(token)
    }
}

/// A byte of an identifier, a keyword, or a number: ASCII alphanumerics, `_`,
/// `$`, and every byte of a non-ASCII character.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}
