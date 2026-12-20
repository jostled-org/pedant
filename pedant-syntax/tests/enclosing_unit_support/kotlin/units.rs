//! The recovery refusal, and the enclosing units the Kotlin table narrows to.

use pedant_syntax::{
    LineSpan, Location, SourceUnitKind, StructureError, StructureInventoryLimits, SyntaxLanguage,
    enclosing_unit, structure_inventory,
};

use crate::fixture_support::assert_absent;
use crate::fixtures::{KOTLIN, Row};
use crate::positions::point_of;
use crate::table::{assert_rows, assert_table};
use pedant_syntax::tree_sitter::{parse, walk_descendants};

const LANGUAGE: SyntaxLanguage = SyntaxLanguage::Kotlin;

/// A recovered tree refuses the inventory and answers no unit.
///
/// One row holds an `ERROR` node and the other only a `MISSING` token, so the
/// refusal reads the whole recovery rule rather than one node kind of it. The
/// node kinds each row's tree holds are asserted, so the second row cannot
/// quietly become a second `ERROR` row.
#[test]
fn error_tree_refuses_inventory_and_units() {
    for (label, source, probe, holds_error) in [
        (
            "an unclosed brace",
            "fun good(): Int {\n    return 1\n}\n\nfun broken( {\n",
            "return 1",
            true,
        ),
        ("a missing token", "fun f() {\n    g(1\n}\n", "g(1", false),
    ] {
        let tree = parse(source.as_bytes(), LANGUAGE).expect("the grammar recovers a tree");
        let (mut errors, mut missing) = (0_usize, 0_usize);
        walk_descendants(tree.root_node(), |node| {
            errors += usize::from(node.is_error());
            missing += usize::from(node.is_missing());
        });
        assert_eq!(
            (errors > 0, missing > 0 || holds_error),
            (holds_error, true),
            "{label} holds the recovery node it is named for"
        );
        assert_eq!(
            structure_inventory(source, LANGUAGE, StructureInventoryLimits::default()).err(),
            Some(StructureError::Recovered { language: LANGUAGE }),
            "{label} refuses the inventory by naming the recovery"
        );
        assert_eq!(
            enclosing_unit(source, LANGUAGE, point_of(source, probe).into()),
            None,
            "{label} answers no enclosing unit"
        );
    }
}

/// The unit-kind map narrows the table to function, method, class, enum, and
/// type-alias units; a property, an interface, and a package state none.
pub(crate) const ROWS: [Row; 5] = [
    KOTLIN.target,
    Row {
        needle: "return max(count, 1)",
        kind: SourceUnitKind::Function,
        name: Some("build"),
        span: LineSpan { start: 12, end: 14 },
        text: "fun build(count: Int): Int {\n    return max(count, 1)\n}",
    },
    Row {
        needle: "class Service(",
        kind: SourceUnitKind::Class,
        name: Some("Service"),
        span: LineSpan { start: 5, end: 10 },
        text: "class Service(private val base: Int) {\n    fun run(label: String): String {\n        val greeting = \"héllo $label\"\n        return greeting\n    }\n}",
    },
    Row {
        needle: "Fast,",
        kind: SourceUnitKind::Enum,
        name: Some("Speed"),
        span: LineSpan { start: 18, end: 20 },
        text: "enum class Speed {\n    Fast, Slow\n}",
    },
    Row {
        needle: "(Int) -> Unit",
        kind: SourceUnitKind::TypeAlias,
        name: Some("Handler"),
        span: LineSpan { start: 26, end: 26 },
        text: "typealias Handler = (Int) -> Unit",
    },
];

/// A location answers the callable or class holding it, byte for byte.
#[test]
fn enclosing_unit_narrows_to_callable_or_class() {
    assert_table(&KOTLIN, &ROWS);
    // A top-level property, and an interface method with no body, each state a
    // structure and no unit; the interface states none either.
    assert_absent(KOTLIN.source, LANGUAGE, "= 3");
    assert_absent(KOTLIN.source, LANGUAGE, "fun ping()");

    // A method of a local class is not a structure either, because its class
    // is not one, so its body answers the function that holds the class.
    let local_class = "fun outer() {\n    class Local {\n        fun m() {\n            work()\n        }\n    }\n}\n";
    assert_rows(
        local_class,
        LANGUAGE,
        &[Row {
            needle: "work()",
            kind: SourceUnitKind::Function,
            name: Some("outer"),
            span: LineSpan { start: 1, end: 7 },
            text: local_class.trim_end(),
        }],
    );

    // A local function is not a structure, so its body answers the method
    // that holds it.
    let source = "class Holder {\n    fun outer(): Int {\n        fun local() = 7\n        return local()\n    }\n}\n";
    assert_rows(
        source,
        LANGUAGE,
        &[Row {
            needle: "= 7",
            kind: SourceUnitKind::Method,
            name: Some("outer"),
            span: LineSpan { start: 2, end: 5 },
            text: "fun outer(): Int {\n        fun local() = 7\n        return local()\n    }",
        }],
    );
    assert_eq!(
        enclosing_unit(
            source,
            LANGUAGE,
            Location {
                line: 1,
                column: Some(1)
            }
        )
        .map(|unit| unit.kind),
        Some(SourceUnitKind::Class),
        "the class header answers the class"
    );
}
