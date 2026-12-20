//! The text the Svelte grammar reads: the component, with what the grammar's
//! own scan misreads made inert, and the Svelte 5 forms it has no rule for
//! restated in forms it has.
//!
//! The grammar's scan reads a regular expression as code, so a quote, brace,
//! parenthesis, or `//` inside one moves where it thinks a tag ends. It splits
//! `{#each}` at the first `as` it meets, even the end of a name such as
//! `areas`, or the `as` of a TypeScript `as const`. It reads braces in a
//! `<script generics="…">` as markup. It has no rule for an `{#each}` without
//! an item, or for `{@attach …}`. The view:
//!
//! - writes `_` over each byte of a regular expression in a markup tag, over
//!   each `a` before the `as` that really separates an `{#each}` source from
//!   its binding, and over each brace in a `<script>` or `<style>` start tag;
//! - inserts the `as` an `{#each}` without an item lacks: `items` reads as
//!   `items as _`, and `items, i` as `itemsas  i`, the comma written as the
//!   space the grammar needs after `as`, so the index is the binding and the
//!   source ends where the comma stood;
//! - writes `{@attach x}` as the spread `{...    x}`, the same length.
//!
//! Each in-place change writes one ASCII byte over one ASCII byte. Only the
//! insertions move offsets, and [`GrammarView::source_range`] maps every
//! offset the grammar reports back to the component, where a region's text is
//! read.

use std::ops::Range;

use super::lexer::{self, Kind, Scanned, Token};

/// The byte the view writes over hidden text.
const INERT: u8 = b'_';

/// What the view writes over `@attach`: a spread, padded to its length.
const ATTACH_AS_SPREAD: &[u8; 7] = b"...    ";

/// A component as the grammar reads it, and the way back to the component.
pub(super) struct GrammarView {
    text: String,
    /// In component order, which is their order in the view too.
    insertions: Vec<Insertion>,
}

/// Text the view holds and the component does not.
struct Insertion {
    /// The component offset it sits before.
    source: usize,
    /// Its bytes in the view.
    view: Range<usize>,
}

impl GrammarView {
    /// The view of `source`.
    pub(super) fn new(source: &str) -> Self {
        let mut edits = Edits {
            source,
            bytes: source.as_bytes().to_vec(),
            insertions: Vec::new(),
            scanned: Scanned::default(),
        };
        let mut at = 0;
        while let Some(found) = edits.next_markup(at) {
            at = found;
        }
        edits.finish()
    }

    /// The text the grammar parses.
    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// The component offset of view offset `offset`. An offset inside
    /// inserted text maps to where the insertion sits.
    pub(super) fn source_offset(&self, offset: usize) -> usize {
        let passed = self
            .insertions
            .partition_point(|insertion| insertion.view.start <= offset);
        match self.insertions.get(..passed).and_then(<[_]>::last) {
            Some(last) => last.source + offset.saturating_sub(last.view.end),
            None => offset,
        }
    }

    /// The component bytes view bytes `range` name. Inserted text names none.
    pub(super) fn source_range(&self, range: &Range<usize>) -> Range<usize> {
        self.source_offset(range.start)..self.source_offset(range.end)
    }
}

/// The view being written.
struct Edits<'source> {
    source: &'source str,
    /// The component's bytes, with every in-place change made.
    bytes: Vec<u8>,
    /// Each insertion: the component offset it sits before, and its text.
    insertions: Vec<(usize, &'static str)>,
    scanned: Scanned,
}

impl Edits<'_> {
    /// Edit the next markup tag, script, or style at or after `from`, and
    /// answer the offset after it.
    fn next_markup(&mut self, from: usize) -> Option<usize> {
        let mut at = from;
        loop {
            let found = at + self.source.get(at..)?.find(['{', '<'])?;
            let rest = self.source.get(found..).unwrap_or("");
            if rest.starts_with('{') {
                return Some(self.tag(found));
            }
            at = found + self.skip_element(found, rest).unwrap_or(1);
        }
    }

    /// How far a `<` at `start` opens text that holds no markup tag: a
    /// comment, a script, or a style, to its end. A script's or style's start
    /// tag holds static attributes, so its braces are hidden.
    fn skip_element(&mut self, start: usize, rest: &str) -> Option<usize> {
        if rest.starts_with("<!--") {
            return Some(comment_end(rest).unwrap_or(rest.len()));
        }
        let name = ["script", "style"]
            .into_iter()
            .find(|name| opens_element(rest, name))?;
        let tag_end = start_tag_end(rest);
        self.hide(&(start..start + tag_end), |byte| {
            matches!(byte, b'{' | b'}')
        });
        let close = format!("</{name}");
        // From the start tag's end, so a start tag that spells the end tag is
        // passed once and not once for each time it does.
        let body = rest.get(tag_end..).unwrap_or("");
        let length = find_ignoring_case(body, &close).map_or(body.len(), |end| end + close.len());
        Some(tag_end + length)
    }

    /// Edit the tag whose `{` is at `open`, and answer the offset after it.
    fn tag(&mut self, open: usize) -> usize {
        let sigil = sigil(self.source, open);
        let head = match self.source.as_bytes().get(sigil) {
            Some(b'/') if closes_block(self.source, sigil + 1) => {
                return after_close(self.source, open);
            }
            Some(b'#' | b':' | b'@') => tag_head(self.source, sigil + 1),
            _ => "",
        };
        let body = match head.is_empty() {
            true => open + 1,
            false => sigil + 1 + head.len(),
        };
        let (tokens, end) = lexer::tag(self.source, body, &mut self.scanned);
        let end = end.unwrap_or(self.source.len());
        for regex in tokens.iter().filter(|token| token.kind == Kind::Regex) {
            self.hide(&regex.span, |_| true);
        }
        match head {
            "each" => self.each(&tokens, body, end),
            "attach" => self.write(sigil, ATTACH_AS_SPREAD),
            _ => {}
        }
        end + 1
    }

    /// Let the grammar split an `{#each}` header whose body runs from `body`
    /// to `end` at its real `as`, and give one without an item an `as`.
    fn each(&mut self, tokens: &[Token], body: usize, end: usize) {
        if let Some(separator) = each_separator(self.source, tokens) {
            self.hide(&(body..separator.span.start), |byte| byte == b'a');
            return;
        }
        let index = tokens.iter().rev().find(|token| {
            token.kind == Kind::Punct && token.depth == 0 && lexer::text(self.source, token) == ","
        });
        let Some(comma) = index.map(|token| token.span.start) else {
            self.hide(&(body..end), |byte| byte == b'a');
            self.insertions.push((end, " as _"));
            return;
        };
        self.hide(&(body..comma), |byte| byte == b'a');
        self.write(comma, b" ");
        self.insertions.push((comma, "as"));
    }

    /// Write [`INERT`] over each ASCII byte in `span` that `chosen` accepts.
    fn hide(&mut self, span: &Range<usize>, chosen: impl Fn(u8) -> bool) {
        let bytes = self.bytes.get_mut(span.start..span.end).unwrap_or(&mut []);
        for byte in bytes
            .iter_mut()
            .filter(|byte| byte.is_ascii() && chosen(**byte))
        {
            *byte = INERT;
        }
    }

    /// Write `text` over the ASCII bytes from `at`.
    fn write(&mut self, at: usize, text: &[u8]) {
        let bytes = self.bytes.get_mut(at..at + text.len()).unwrap_or(&mut []);
        for (byte, new) in bytes
            .iter_mut()
            .zip(text)
            .filter(|(byte, _)| byte.is_ascii())
        {
            *byte = *new;
        }
    }

    /// The view: the changed bytes, with each insertion in its place.
    fn finish(self) -> GrammarView {
        let mut text = Vec::with_capacity(self.bytes.len() + 8 * self.insertions.len());
        let mut insertions = Vec::with_capacity(self.insertions.len());
        let mut copied = 0;
        for (at, inserted) in &self.insertions {
            text.extend_from_slice(self.bytes.get(copied..*at).unwrap_or(&[]));
            let start = text.len();
            text.extend_from_slice(inserted.as_bytes());
            insertions.push(Insertion {
                source: *at,
                view: start..text.len(),
            });
            copied = *at;
        }
        text.extend_from_slice(self.bytes.get(copied..).unwrap_or(&[]));
        GrammarView {
            text: String::from_utf8(text).unwrap_or_else(|_| self.source.to_owned()),
            insertions,
        }
    }
}

/// Whether `rest` opens the element `name`: `<name` and then whitespace,
/// `>`, or `/`, in any case.
fn opens_element(rest: &str, name: &str) -> bool {
    let named = rest
        .get(1..=name.len())
        .is_some_and(|tag| tag.eq_ignore_ascii_case(name));
    let bounded = rest
        .as_bytes()
        .get(name.len() + 1)
        .is_some_and(|byte| byte.is_ascii_whitespace() || matches!(byte, b'>' | b'/'));
    named && bounded
}

/// The length of the start tag `rest` opens, to its `>` outside any quoted
/// attribute value.
fn start_tag_end(rest: &str) -> usize {
    let mut quote = None;
    for (index, byte) in rest.bytes().enumerate() {
        quote = match (quote, byte) {
            (None, b'>') => return index + 1,
            (None, b'"' | b'\'') => Some(byte),
            (Some(open), _) if open == byte => None,
            (unchanged, _) => unchanged,
        };
    }
    rest.len()
}

/// The length of the comment `rest` opens. Its `<!--` shares no dash with its
/// end, so `<!-->` ends nothing, as the grammar and the compiler read it.
pub(super) fn comment_end(rest: &str) -> Option<usize> {
    let opened = "<!--".len();
    rest.get(opened..)?
        .find("-->")
        .map(|end| opened + end + "-->".len())
}

/// Where `needle` first stands in `text`, in any case.
pub(super) fn find_ignoring_case(text: &str, needle: &str) -> Option<usize> {
    text.as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Where the sigil of the tag whose `{` is at `open` stands, when it has one:
/// whitespace may come before it.
pub(super) fn sigil(source: &str, open: usize) -> usize {
    let rest = source.get(open + 1..).unwrap_or("");
    open + 1 + rest.len() - rest.trim_start().len()
}

/// The block or tag name after a sigil at `start`, such as `each` or `html`.
fn tag_head(source: &str, start: usize) -> &str {
    let rest = source.get(start..).unwrap_or("");
    let length = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
    rest.get(..length).unwrap_or("")
}

/// Whether the text at `start`, after a `{/`, is a block name and the `}`
/// that closes the tag, as in `{/if}`. A regular expression cannot take that
/// shape, since it would have no closing `/`.
pub(super) fn closes_block(source: &str, start: usize) -> bool {
    let rest = source.get(start..).unwrap_or("");
    let name = tag_head(source, start);
    let after = rest.get(name.len()..).unwrap_or("").trim_start();
    !name.is_empty() && after.starts_with('}')
}

/// The offset after the `}` that ends a closing tag such as `{/if}`.
pub(super) fn after_close(source: &str, open: usize) -> usize {
    source
        .get(open..)
        .and_then(|rest| rest.find('}'))
        .map_or(source.len(), |close| open + close + 1)
}

/// The `as` that separates an `{#each}` source from its binding: the last one
/// at the top level that follows an operand, not a `,` or another `as`.
///
/// A source may hold its own `as`, as in `rows as const as row`, but a
/// binding, an index, or a key holds none at the top level, so the last one
/// separates. An `as` after `,` or `as` names an index or a binding.
fn each_separator<'tokens>(source: &str, tokens: &'tokens [Token]) -> Option<&'tokens Token> {
    let is_as = |token: &Token| {
        token.kind == Kind::Word && token.depth == 0 && lexer::text(source, token) == "as"
    };
    let separates = |pair: &[Token]| match pair {
        [before, word] => is_as(word) && !is_as(before) && lexer::text(source, before) != ",",
        _ => false,
    };
    tokens
        .windows(2)
        .rev()
        .find(|pair| separates(pair))
        .and_then(|pair| pair.get(1))
}
