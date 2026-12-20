//! The line scan: the fallback for a build that links no Kotlin grammar, or a
//! source whose tree recovered from an error.
//!
//! It reads the same tables as the tree tier, one line at a time. It cannot
//! tell code from a comment or resolve an import alias, so it is the fallback,
//! never a peer: a call written in a comment reports here.

use std::sync::Arc;

use pedant_types::{Capability, FindingOrigin, Language};

use super::context::Reading;
use super::headers;
use super::patterns::{
    CLOCK_DATE, EXEC_REGISTRATIONS, EXEC_TASK, EXTERNAL, MEMBER_CALLS, NAMED_CALLS, PROCESS_BLOCKS,
    QUALIFIED_CALLS, SCRIPT_ANNOTATION_CAPABILITIES, SCRIPT_ANNOTATIONS, import_pattern,
};
use crate::sink::Sink;

/// What opens an annotation of the whole file.
const FILE_TARGET: &str = "@file:";

/// One table row found on a line: its byte span, what it means, and its
/// evidence.
struct Hit {
    start: usize,
    end: usize,
    capability: Capability,
    evidence: &'static str,
}

/// What must stand before and after a fragment for it to count.
#[derive(Clone, Copy)]
enum Shape {
    /// A call by name: no identifier character before it, `(` right after.
    Call,
    /// A qualified or member call: `(` or a trailing lambda's `{` after it.
    Invoked,
    /// A Gradle block: a trailing lambda's `{` after it.
    Block,
    /// Text that stands on its own: no identifier character on either side.
    Word,
    /// A modifier: a word that whitespace follows.
    Modifier,
}

/// Everything the line scan reads from `source`.
pub(super) fn read(source: &str, path: &Arc<str>, script: bool) -> Reading {
    let mut sink = Sink::new(path, Language::Kotlin);
    for (row, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        import_line(trimmed, (row, indent), &mut sink);
        if script {
            file_annotations(line, row, &mut sink);
        }
        for hit in line_hits(line) {
            sink.at_position(
                (row, hit.start),
                hit.capability,
                hit.evidence,
                FindingOrigin::CodeSite,
            );
        }
    }
    Reading {
        findings: sink.into_ordered(),
        declares_plugin: headers::declares_plugin(source),
    }
}

/// An `import a.b.C`, `import a.b.*`, or `import a.b.C as D` line.
fn import_line(trimmed: &str, at: (usize, usize), sink: &mut Sink<'_>) {
    let Some(name) = trimmed
        .strip_prefix("import ")
        .and_then(|rest| rest.split_whitespace().next())
    else {
        return;
    };
    let name = name.trim_end_matches(';');
    let (name, wildcard) = match name.strip_suffix(".*") {
        Some(package) => (package, true),
        None => (name, false),
    };
    if let Some((pattern, capability)) = import_pattern(name, wildcard) {
        sink.at_position(at, capability, pattern, FindingOrigin::Import);
    }
}

/// Every `@file:DependsOn(…)` and `@file:Repository(…)` on one line of a
/// script, alone or in a `@file:[…]` list. Each reports where its `@` stands.
fn file_annotations(line: &str, row: usize, sink: &mut Sink<'_>) {
    if !line.trim_start().starts_with(FILE_TARGET) {
        return;
    }
    let annotations = line.match_indices(FILE_TARGET).flat_map(|(target, _)| {
        let rest = &line[target + FILE_TARGET.len()..];
        let own = rest.split(FILE_TARGET).next().unwrap_or(rest);
        SCRIPT_ANNOTATIONS
            .iter()
            .flat_map(move |&(name, evidence)| {
                occurrences(own, name, Shape::Call).map(move |_| (target, evidence))
            })
    });
    for (target, evidence) in annotations {
        for capability in SCRIPT_ANNOTATION_CAPABILITIES {
            sink.at_position(
                (row, target),
                capability,
                evidence,
                FindingOrigin::Attribute,
            );
        }
    }
}

/// Every table row on one line, without a row another row already covers.
///
/// `Files.delete(` holds `.delete(` and `providers.exec {` holds `exec {`; the
/// longer row is the one the line states, as the tree tier would read it.
fn line_hits(line: &str) -> Box<[Hit]> {
    let mut hits = Vec::new();
    let mut add = |fragment: &str, shape: Shape, capability: Capability, evidence: &'static str| {
        hits.extend(occurrences(line, fragment, shape).map(|(start, end)| Hit {
            start,
            end,
            capability,
            evidence,
        }));
    };
    for &(name, capability) in NAMED_CALLS {
        add(name, Shape::Call, capability, name);
    }
    let (date, date_evidence) = CLOCK_DATE;
    add(
        &format!("{date}()"),
        Shape::Word,
        Capability::SystemTime,
        date_evidence,
    );
    for &name in PROCESS_BLOCKS {
        add(name, Shape::Block, Capability::ProcessExec, name);
    }
    for &(pattern, capability) in QUALIFIED_CALLS {
        add(pattern, Shape::Invoked, capability, pattern);
    }
    for &(name, capability) in MEMBER_CALLS {
        add(&format!(".{name}"), Shape::Invoked, capability, name);
    }
    for &(member, evidence) in EXEC_REGISTRATIONS {
        add(
            &format!("{member}<{EXEC_TASK}>"),
            Shape::Word,
            Capability::ProcessExec,
            evidence,
        );
    }
    add(EXTERNAL, Shape::Modifier, Capability::Ffi, EXTERNAL);
    widest(hits)
}

/// The hits no other hit contains, in line order.
fn widest(mut hits: Vec<Hit>) -> Box<[Hit]> {
    hits.sort_by_key(|hit| (hit.start, std::cmp::Reverse(hit.end)));
    let mut kept: Vec<Hit> = Vec::with_capacity(hits.len());
    for hit in hits {
        let covered = kept
            .last()
            .is_some_and(|wider| wider.start <= hit.start && hit.end <= wider.end);
        if !covered {
            kept.push(hit);
        }
    }
    kept.into_boxed_slice()
}

/// The spans where `fragment` sits on `line` in `shape`.
///
/// A member fragment opens with its `.`, so its span starts at the member name.
fn occurrences<'a>(
    line: &'a str,
    fragment: &'a str,
    shape: Shape,
) -> impl Iterator<Item = (usize, usize)> + 'a {
    let lead = usize::from(fragment.starts_with('.'));
    line.match_indices(fragment)
        .map(|(start, _)| (start, start + fragment.len()))
        .filter(move |&(start, end)| fits(line, start, end, shape))
        .map(move |(start, end)| (start + lead, end))
}

/// Whether the text around `start..end` gives the fragment its `shape`.
fn fits(line: &str, start: usize, end: usize, shape: Shape) -> bool {
    let bytes = line.as_bytes();
    let before_free = start == 0 || !is_identifier(bytes[start - 1]) || bytes[start] == b'.';
    let after = bytes.get(end).copied();
    let next = line[end..].trim_start().as_bytes().first().copied();
    before_free
        && match shape {
            Shape::Call => after == Some(b'('),
            Shape::Invoked => {
                matches!(next, Some(b'(' | b'{')) && !after.is_some_and(is_identifier)
            }
            Shape::Block => next == Some(b'{') && !after.is_some_and(is_identifier),
            Shape::Word => !after.is_some_and(is_identifier),
            Shape::Modifier => matches!(after, Some(b' ' | b'\t')),
        }
}

/// Whether `byte` can continue a Kotlin identifier.
fn is_identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
