//! Whether a component's elements nest deeper than the Svelte grammar can read.
//!
//! The grammar's scanner keeps the open elements in a fixed buffer, which it
//! writes and reads back at every token. An element past the end of the buffer
//! loses its name, so no end tag matches it. The scanner still rebuilds an entry
//! for each one, so a deep component costs its length squared. This reading
//! finds the first element that does not fit, and the component is refused there
//! before the grammar sees it.
//!
//! The grammar can still read some components that this refuses, such as one
//! that never closes its elements past the buffer, and one that closes about two
//! hundred component elements with the end tag of another.

use super::lexer::{self, Scanned};
use super::view::{after_close, closes_block, comment_end, find_ignoring_case, sigil};

/// The bytes the scanner keeps its state in.
const BUFFER: usize = 1024;

/// The bytes of that buffer that count the elements.
const COUNTS: usize = 4;

/// The longest name the scanner keeps, in characters.
const LONGEST_NAME: usize = 255;

/// The name a block stands under among the open elements. No element has it.
const BLOCK: &str = "{";

/// Elements that hold nothing and take no end tag.
const VOID: [&str; 23] = [
    "area", "base", "basefont", "bgsound", "br", "col", "command", "embed", "frame", "hr", "image",
    "img", "input", "isindex", "keygen", "link", "menuitem", "meta", "nextid", "param", "source",
    "track", "wbr",
];

/// Elements whose start tag ends an open `<p>`.
const ENDS_PARAGRAPH: [&str; 26] = [
    "address",
    "article",
    "aside",
    "blockquote",
    "details",
    "div",
    "dl",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
];

/// The byte of `markup` where the first element that does not fit opens.
pub(super) fn too_deep(markup: &str) -> Option<usize> {
    let mut open = OpenElements::default();
    let mut tags = Tags {
        markup,
        at: 0,
        whole: true,
        scanned: Scanned::default(),
    };
    std::iter::from_fn(|| tags.next())
        .find(|tag| !open.admits(tag))
        .map(|tag| tag.start)
}

/// One open element or block, and how much of the buffer is used with it in.
struct Element<'markup> {
    name: &'markup str,
    used: usize,
}

/// The elements open at one place in the markup, outermost first.
#[derive(Default)]
struct OpenElements<'markup>(Vec<Element<'markup>>);

impl<'markup> OpenElements<'markup> {
    /// Take `tag` in, and answer whether every open element still fits.
    fn admits(&mut self, tag: &Tag<'markup>) -> bool {
        match tag.role {
            Role::Closes => self.close(tag.name),
            Role::OpensBlock => self.0.push(Element {
                name: BLOCK,
                used: self.used(),
            }),
            Role::HoldsNothing => self.end_for(tag.name),
            Role::Opens => {
                self.end_for(tag.name);
                self.open(tag.name);
            }
        }
        self.used() < BUFFER
    }

    /// The bytes of the buffer the open elements take.
    fn used(&self) -> usize {
        self.0.last().map_or(COUNTS, |element| element.used)
    }

    fn open(&mut self, name: &'markup str) {
        let used = self.used() + kept(name);
        self.0.push(Element { name, used });
    }

    /// End each innermost element that cannot hold a `next`. The scanner ends
    /// none that a block is open in, and no block ends this way.
    fn end_for(&mut self, next: &str) {
        while self.0.last().is_some_and(|holder| ends(holder.name, next)) {
            self.0.pop();
        }
    }

    /// Close the nearest open `name`, and every element left open inside it.
    /// An end tag that closes nothing in its own block is no element's.
    fn close(&mut self, name: &str) {
        let nearest = self
            .0
            .iter()
            .rposition(|element| element.name == name || element.name == BLOCK);
        if let Some(index) = nearest.filter(|index| self.0[*index].name == name) {
            self.0.truncate(index);
        }
    }
}

/// The bytes the scanner keeps for an element: one for an HTML element, and
/// its name besides for any other.
///
/// Never more than the scanner keeps. A lowercase name counts as an HTML
/// element's, known or not. A name counts to its first character outside ASCII,
/// because the C library decides whether the scanner reads on from there.
fn kept(name: &str) -> usize {
    let read = name.bytes().take_while(u8::is_ascii);
    let plain = read
        .clone()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    match plain {
        true => 1,
        false => 2 + read.count().min(LONGEST_NAME),
    }
}

/// Whether the start tag of `next` ends an open `holder`, as the scanner
/// decides it.
fn ends(holder: &str, next: &str) -> bool {
    match holder {
        "li" => next == "li",
        "dt" | "dd" => matches!(next, "dt" | "dd"),
        "p" => ENDS_PARAGRAPH.contains(&next),
        "colgroup" => next != "col",
        "rb" | "rt" | "rp" => matches!(next, "rb" | "rt" | "rp"),
        "optgroup" => next == "optgroup",
        "tr" => next == "tr",
        "td" | "th" => matches!(next, "td" | "th" | "tr"),
        _ => false,
    }
}

/// What a tag does to the elements open around it.
enum Role {
    Opens,
    Closes,
    /// A void or self-closed element.
    HoldsNothing,
    /// A block such as `{#if a}`. Its end, `{/if}`, closes [`BLOCK`].
    OpensBlock,
}

struct Tag<'markup> {
    start: usize,
    name: &'markup str,
    role: Role,
}

/// The tags of some markup, its blocks' included, in order.
struct Tags<'markup> {
    markup: &'markup str,
    at: usize,
    /// Whether everything opened so far has an end. Once a brace, a comment, or
    /// a tag has none, the grammar refuses the component, and looking for the
    /// end of each later one would read the rest of the markup every time. From
    /// there on a tag is its name, and nothing hides one.
    whole: bool,
    scanned: Scanned,
}

impl<'markup> Tags<'markup> {
    fn next(&mut self) -> Option<Tag<'markup>> {
        loop {
            let rest = self.markup.get(self.at..)?;
            let start = self.at + rest.find(['{', '<'])?;
            if let Some(tag) = self.step(start) {
                return Some(tag);
            }
        }
    }

    /// Step past what the `{` or `<` at `start` opens, which may be a tag.
    fn step(&mut self, start: usize) -> Option<Tag<'markup>> {
        let rest = self.markup.get(start..)?;
        if rest.starts_with('{') {
            let mut scanned = self.scanned;
            self.at = self.past(start, |markup| after_braces(markup, start, &mut scanned));
            self.scanned = scanned;
            return block(self.markup, start);
        }
        if rest.starts_with("<!--") {
            self.at = self.past(start, |_| comment_end(rest).map(|end| start + end));
            return None;
        }
        self.tag(start, rest)
    }

    /// The tag whose `<` is at `start`, if one is, stepping past it.
    fn tag(&mut self, start: usize, rest: &'markup str) -> Option<Tag<'markup>> {
        self.at = start + 1;
        let opened = rest.get(1..)?.trim_start();
        let closes = opened.starts_with('/');
        let named = opened.strip_prefix('/').unwrap_or(opened).trim_start();
        let length = named
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | ':' | '.')))
            .unwrap_or(named.len());
        let name = named.get(..length).filter(|name| !name.is_empty())?;
        let after = start + rest.len() - named.len() + length;
        self.at = after;
        if closes {
            return Some(Tag {
                start,
                name,
                role: Role::Closes,
            });
        }
        let mut scanned = self.scanned;
        self.at = self.past(after - 1, |markup| {
            start_tag_end(markup, after, &mut scanned)
        });
        self.scanned = scanned;
        let self_closed = self.whole && self.markup.get(..self.at)?.ends_with("/>");
        let role = match self_closed || VOID.contains(&name) {
            true => Role::HoldsNothing,
            false => Role::Opens,
        };
        if matches!((name, &role), ("script" | "style", Role::Opens)) {
            let body = self.at;
            self.at = self.past(body - 1, |markup| raw_text_end(markup, body, name));
        }
        Some(Tag { start, name, role })
    }

    /// Where what opens at `start` ends, or the byte after `start` when it has
    /// no end.
    fn past(&mut self, start: usize, end: impl FnOnce(&str) -> Option<usize>) -> usize {
        let found = self.whole.then(|| end(self.markup)).flatten();
        self.whole = found.is_some();
        found.unwrap_or(start + 1)
    }
}

/// What the `{` at `start` does, when it starts or ends a block.
fn block(markup: &str, start: usize) -> Option<Tag<'_>> {
    let sigil = sigil(markup, start);
    let role = match markup.as_bytes().get(sigil)? {
        b'#' => Role::OpensBlock,
        b'/' if closes_block(markup, sigil + 1) => Role::Closes,
        _ => return None,
    };
    Some(Tag {
        start,
        name: BLOCK,
        role,
    })
}

/// The byte after the `}` that closes the `{` at `open`.
fn after_braces(markup: &str, open: usize, scanned: &mut Scanned) -> Option<usize> {
    let sigil = sigil(markup, open);
    let closing = markup.as_bytes().get(sigil) == Some(&b'/') && closes_block(markup, sigil + 1);
    match closing {
        true => Some(after_close(markup, open)),
        false => lexer::tag(markup, open + 1, scanned).1.map(|end| end + 1),
    }
}

/// The byte after the `>` that ends a start tag, read from inside the tag.
fn start_tag_end(markup: &str, inside: usize, scanned: &mut Scanned) -> Option<usize> {
    let mut at = inside;
    let mut quote = None;
    loop {
        let byte = *markup.as_bytes().get(at)?;
        // A brace holds code, in a quoted value too.
        at = match byte {
            b'{' => after_braces(markup, at, scanned)?,
            _ => at + 1,
        };
        quote = match (quote, byte) {
            (None, b'>') => return Some(at),
            (None, b'"' | b'\'') => Some(byte),
            (Some(open), _) if open == byte => None,
            (unchanged, _) => unchanged,
        };
    }
}

/// The byte where the end tag of a script or a style starts.
fn raw_text_end(markup: &str, inside: usize, name: &str) -> Option<usize> {
    find_ignoring_case(markup.get(inside..)?, &format!("</{name}")).map(|end| inside + end)
}
