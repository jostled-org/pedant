//! The enclosing units one bounded Go fact inventory anchors.
//!
//! A submodule of `tests/enclosing_unit.rs`, reached through a `#[path]`
//! attribute. The inventory is the sole Go declaration index, so it must answer
//! the enclosing-unit question the public extraction API answers, over the
//! same [`go_fact_source`](crate::go_fact_source) bytes every other fact claim
//! reads.

use pedant_syntax::go::GoFileFacts;
use pedant_syntax::tree_sitter::SourceUnitAnchor;
use pedant_syntax::{Location, SourceUnitKind};

/// The inventory is the sole Go declaration index, so it answers the same
/// enclosing-unit question the public extraction API does.
pub(crate) fn assert_anchors(facts: &GoFileFacts<'_>) {
    let anchors = facts.enclosing_unit_anchors(&[
        Location {
            line: 36,
            column: Some(2),
        },
        Location {
            line: 41,
            column: Some(2),
        },
        Location {
            line: 18,
            column: Some(2),
        },
        Location {
            line: 23,
            column: Some(2),
        },
        Location {
            line: 4,
            column: Some(1),
        },
    ]);
    let stated: Box<[String]> = anchors.iter().map(render_anchor).collect();
    assert_eq!(
        &*stated,
        &[
            "function build 30:1",
            "method Run 40:1",
            "struct Config 17:1",
            "none",
            "none",
        ],
        "only functions, methods, and struct types anchor a unit"
    );
}

/// One enclosing-unit answer as this module compares it, or `none`.
///
/// Rendered rather than tupled so a failure prints the row a reader can find in
/// the fixture, and so this module states one comparison shape rather than a
/// second one beside the import rows.
fn render_anchor(anchor: &Option<SourceUnitAnchor>) -> String {
    let Some(anchor) = anchor else {
        return String::from("none");
    };
    let column = anchor
        .start
        .column
        .expect("an anchor's start comes from a byte offset, so it carries a column");
    format!(
        "{} {} {}:{column}",
        unit_kind_name(anchor.kind),
        anchor.name.as_deref().unwrap_or("<unnamed>"),
        anchor.start.line
    )
}

/// The spelling one unit kind is written down as.
///
/// The three Go declarations that carry a unit are named; every other kind is a
/// failure this table would have to be revised to accept, so it is spelled out
/// rather than derived from `Debug`.
fn unit_kind_name(kind: SourceUnitKind) -> &'static str {
    match kind {
        SourceUnitKind::Function => "function",
        SourceUnitKind::Method => "method",
        SourceUnitKind::Struct => "struct",
        other => panic!("Go anchors no {other:?} unit"),
    }
}
