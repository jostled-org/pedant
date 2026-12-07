//! Raw text that holds two regions: `{#await promise then value}` and an
//! `{#each}` binding with its `(key)`.
//!
//! The Svelte grammar leaves both as one raw text. Each is split only where
//! the code itself cannot be, at the top level outside any bracket or string,
//! so `p.then(x)` and a destructured `{ id, then }` stay whole.

use std::ops::Range;

/// `range` without the ASCII whitespace at either end.
pub(super) fn trimmed(source: &str, range: Range<usize>) -> Range<usize> {
    let text = source.get(range.clone()).unwrap_or("");
    let start = range.start + (text.len() - text.trim_start().len());
    let end = range.end - (text.len() - text.trim_end().len());
    start..end.max(start)
}

/// The promise of an `{#await}`, and the binding after its `then` or
/// `catch`, when the tag names one.
pub(super) fn await_parts(
    source: &str,
    range: Range<usize>,
) -> (Range<usize>, Option<Range<usize>>) {
    let text = source.get(range.clone()).unwrap_or("");
    let Some(keyword) = top_level_keyword(text) else {
        return (range, None);
    };
    let promise = trimmed(source, range.start..range.start + keyword.start);
    let binding = trimmed(source, range.start + keyword.end..range.end);
    (promise, (!binding.is_empty()).then_some(binding))
}

/// The binding of an `{#each … as …}`, and its `(key)` when it is keyed.
pub(super) fn each_parts(
    source: &str,
    range: Range<usize>,
) -> (Range<usize>, Option<Range<usize>>) {
    let text = source.get(range.clone()).unwrap_or("");
    let Some(open) = key_open(text) else {
        return (range, None);
    };
    let binding = trimmed(source, range.start..range.start + open);
    match binding.is_empty() {
        true => (range, None),
        false => (
            binding,
            Some(trimmed(source, range.start + open + 1..range.end - 1)),
        ),
    }
}

/// Where the `(` of a trailing `(key)` opens, if `text` ends in one.
fn key_open(text: &str) -> Option<usize> {
    if !text.ends_with(')') {
        return None;
    }
    let mut depth = 0isize;
    text.bytes().enumerate().rev().find_map(|(index, byte)| {
        depth += match byte {
            b')' => 1,
            b'(' => -1,
            _ => 0,
        };
        (byte == b'(' && depth == 0).then_some(index)
    })
}

/// The first `then` or `catch` that stands alone at the top level of `text`.
fn top_level_keyword(text: &str) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    let mut scan = Scan::default();
    bytes.iter().enumerate().find_map(|(index, byte)| {
        let open = scan.top_level(*byte);
        open.then(|| keyword_at(bytes, index)).flatten()
    })
}

/// A `then` or `catch` starting at `index`, with whitespace before it and
/// whitespace or the end after it.
fn keyword_at(bytes: &[u8], index: usize) -> Option<Range<usize>> {
    let spaced = index
        .checked_sub(1)
        .and_then(|before| bytes.get(before))
        .is_some_and(u8::is_ascii_whitespace);
    if !spaced {
        return None;
    }
    ["then", "catch"].iter().find_map(|word| {
        let end = index + word.len();
        let named = bytes.get(index..end) == Some(word.as_bytes());
        let bounded = bytes.get(end).is_none_or(u8::is_ascii_whitespace);
        (named && bounded).then_some(index..end)
    })
}

/// Bracket depth and string state, one byte at a time.
#[derive(Default)]
struct Scan {
    depth: usize,
    quote: Option<u8>,
    escaped: bool,
}

impl Scan {
    /// Read one byte, and answer whether it sits at the top level outside any
    /// string.
    fn top_level(&mut self, byte: u8) -> bool {
        if let Some(quote) = self.quote {
            self.in_string(quote, byte);
            return false;
        }
        match byte {
            b'\'' | b'"' | b'`' => self.quote = Some(byte),
            b'(' | b'[' | b'{' => self.depth += 1,
            b')' | b']' | b'}' => self.depth = self.depth.saturating_sub(1),
            _ => return self.depth == 0,
        }
        false
    }

    fn in_string(&mut self, quote: u8, byte: u8) {
        let closes = byte == quote && !self.escaped;
        self.escaped = byte == b'\\' && !self.escaped;
        if closes {
            self.quote = None;
        }
    }
}
