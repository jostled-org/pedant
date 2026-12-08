//! Raw text that holds two regions: `{#await promise then value}` and an
//! `{#each}` binding with its `(key)`.
//!
//! The Svelte grammar leaves both as one raw text. Each is split only where
//! the code itself cannot be, at the top level outside any bracket, string,
//! template, comment, or regular expression, so `p.then(x)`, a destructured
//! `{ id, then }`, and `/ then /` stay whole.

use std::ops::Range;

use super::lexer::{self, Kind, Token};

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
    let tokens = lexer::tokens(text);
    let Some(keyword) = block_keyword(text, &tokens) else {
        return (range, None);
    };
    let promise = trimmed(source, range.start..range.start + keyword.start);
    let binding = trimmed(source, range.start + keyword.end..range.end);
    (promise, (!binding.is_empty()).then_some(binding))
}

/// The binding of an `{#each … as …}`, and its `(key)` when it is keyed.
///
/// The key is the `(…)` the last top-level bracket opens. A binding holds a
/// top-level bracket only as a destructuring, `[a, b]` or `{ a }`, which opens
/// at its first byte, so a bracket with nothing before it is no key and the
/// binding stays whole.
pub(super) fn each_parts(
    source: &str,
    range: Range<usize>,
) -> (Range<usize>, Option<Range<usize>>) {
    let text = source.get(range.clone()).unwrap_or("");
    let Some(open) = lexer::tokens(text)
        .into_iter()
        .rev()
        .find(|token| token.kind == Kind::Open && token.depth == 0)
    else {
        return (range, None);
    };
    let key_start = range.start + open.span.start;
    let binding = trimmed(source, range.start..key_start);
    match binding.is_empty() {
        true => (range, None),
        false => (binding, Some(trimmed(source, key_start + 1..range.end - 1))),
    }
}

/// The first `then` or `catch` at the top level of `text` that follows an
/// operand and is no member name, as `.then` is.
fn block_keyword(text: &str, tokens: &[Token]) -> Option<Range<usize>> {
    tokens.windows(2).find_map(|pair| match pair {
        [before, word] => {
            let named = matches!(lexer::text(text, word), "then" | "catch");
            let keyword = word.kind == Kind::Word && word.depth == 0 && named;
            (keyword && lexer::text(text, before) != ".").then(|| word.span.clone())
        }
        _ => None,
    })
}
