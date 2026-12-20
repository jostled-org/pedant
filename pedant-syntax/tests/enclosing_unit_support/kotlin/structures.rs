//! The Kotlin structure table and current Kotlin syntax, each stated as a whole
//! inventory.

use pedant_syntax::{
    StructureError, StructureInventory, StructureInventoryLimits, StructureKind, SyntaxLanguage,
    structure_inventory,
};

use super::current_syntax::CURRENT_SYNTAX;
use super::rows::{Expected, TABLE, TABLE_SOURCE};

const LANGUAGE: SyntaxLanguage = SyntaxLanguage::Kotlin;

/// Names that a local, anonymous, or initializer-scoped declaration carries,
/// none of which is a structure. The members of a local class and of a class
/// inside an object literal are here too: their class is not a structure, so
/// neither is anything it holds.
const NOT_STRUCTURES: [&str; 9] = [
    "run",
    "inInit",
    "local",
    "Local",
    "x",
    "LocalWithBody",
    "hidden",
    "InsideLiteral",
    "alsoHidden",
];

/// The shallowest depth ceiling [`TABLE_SOURCE`] is admitted beneath.
///
/// Written down rather than searched for by running the walk under test: it
/// is the deepest node level of the grammar's tree, counted by a separate
/// probe over the same grammar, with the root at level zero.
const TABLE_DEPTH: u32 = 11;

/// The complete inventory of one Kotlin source, beneath ample ceilings.
fn inventory_of(source: &str) -> StructureInventory<'_> {
    structure_inventory(source, LANGUAGE, StructureInventoryLimits::default())
        .unwrap_or_else(|refusal| panic!("Kotlin states a complete inventory: {refusal}"))
}

/// Assert one inventory states exactly `expected`, in source order.
fn assert_inventory(source: &str, expected: &[Expected]) {
    let inventory = inventory_of(source);
    assert_eq!(inventory.language(), LANGUAGE, "read through Kotlin");
    let stated: Box<[_]> = inventory
        .structures()
        .iter()
        .map(|fact| (fact.kind(), fact.name(), fact.owner()))
        .collect();
    let wanted: Box<[_]> = expected
        .iter()
        .map(|row| (row.kind, row.name, row.owner))
        .collect();
    assert_eq!(stated, wanted, "Kotlin states its rows in source order");

    for (position, (fact, row)) in inventory.structures().iter().zip(expected).enumerate() {
        let span = fact.span();
        assert_eq!(
            (span.start_line(), span.end_line()),
            row.lines,
            "{:?} {:?} covers its lines",
            row.kind,
            row.name
        );
        let text = inventory
            .text_of(position as u32)
            .unwrap_or_else(|| panic!("structure {position} slices its source"));
        assert!(
            text.starts_with(row.opens) && text.ends_with(row.closes),
            "{:?} {:?} opens with {:?} and closes with {:?}, but is {text:?}",
            row.kind,
            row.name,
            row.opens,
            row.closes
        );
    }
}

/// The spec's structure table, every row, and the constructs it excludes.
#[test]
fn recognized_structure_table() {
    assert_inventory(TABLE_SOURCE, TABLE);

    let inventory = inventory_of(TABLE_SOURCE);
    for name in NOT_STRUCTURES {
        assert!(
            inventory
                .structures()
                .iter()
                .all(|fact| fact.name() != Some(name)),
            "{name} is local, anonymous, or a constructor property, so no structure"
        );
    }

    // A Kotlin file is not a module: an empty source and a source of
    // statements state nothing at all, as Go and Bash do.
    assert!(inventory_of("").structures().is_empty());
    assert!(
        inventory_of("println(\"x\")\n").structures().is_empty(),
        "a script statement states no module and no structure"
    );
}

/// A destructuring declaration binds several names, so no one row can name
/// it. The grammar admits one at the top level, as a script writes it, and in
/// a class body; neither is a structure, and the class still is.
#[test]
fn destructuring_declarations_state_no_structure() {
    let source = "val (first, second) = pair\n\nclass Holder {\n    val (x, y) = pair\n}\n";
    let inventory = inventory_of(source);
    let stated: Box<[_]> = inventory
        .structures()
        .iter()
        .map(|fact| (fact.kind(), fact.name()))
        .collect();
    assert_eq!(
        stated.as_ref(),
        [(StructureKind::Class, Some("Holder"))],
        "only the class is a structure"
    );
}

/// A semicolon between a property and its accessor does not end the run: the
/// accessor still belongs to the property's text.
#[test]
fn an_accessor_after_a_semicolon_belongs_to_its_property() {
    let inventory = inventory_of("val size: Int; get() = 2\nval next = 1\n");
    assert_eq!(inventory.text_of(0), Some("val size: Int; get() = 2"));
    assert_eq!(inventory.text_of(1), Some("val next = 1"));
}

/// Windows line endings state the same structures over the same lines.
///
/// The grammar ends a statement at a newline it reads in its own scanner, so a
/// `\r` before that newline is the one place a Kotlin-specific slip would
/// refuse every file a Windows checkout writes.
#[test]
fn crlf_source_states_the_same_table() {
    let crlf = TABLE_SOURCE.replace('\n', "\r\n");
    let inventory = inventory_of(&crlf);
    let stated: Box<[_]> = inventory
        .structures()
        .iter()
        .map(|fact| {
            let span = fact.span();
            (
                fact.kind(),
                fact.name(),
                fact.owner(),
                (span.start_line(), span.end_line()),
            )
        })
        .collect();
    let wanted: Box<[_]> = TABLE
        .iter()
        .map(|row| (row.kind, row.name, row.owner, row.lines))
        .collect();
    assert_eq!(stated, wanted, "a CRLF source states the LF table");

    for (position, row) in TABLE.iter().enumerate() {
        let text = inventory
            .text_of(position as u32)
            .unwrap_or_else(|| panic!("structure {position} slices its source"))
            .replace("\r\n", "\n");
        assert!(
            text.starts_with(row.opens) && text.ends_with(row.closes),
            "{:?} {:?} keeps its extent under CRLF, but is {text:?}",
            row.kind,
            row.name
        );
    }
}

/// Each ceiling admits the table at exactly its own size and refuses one below.
///
/// The structure count is the table's written-down length, and the depth is
/// [`TABLE_DEPTH`], so neither number is read back from the walk under test.
#[test]
fn ceilings_admit_the_table_and_refuse_one_below() {
    let stated = TABLE.len() as u32;
    let held = |depth: u32, structures: u32| {
        let limits = StructureInventoryLimits::new(depth, structures).expect("nonzero ceilings");
        structure_inventory(TABLE_SOURCE, LANGUAGE, limits)
            .map(|inventory| inventory.structures().len() as u32)
    };
    let ample = StructureInventoryLimits::default();

    assert_eq!(
        held(ample.max_syntax_depth(), stated),
        Ok(stated),
        "the table is admitted at its own structure count"
    );
    assert_eq!(
        held(ample.max_syntax_depth(), stated - 1),
        Err(StructureError::StructureCapacityExceeded { limit: stated - 1 }),
        "one structure fewer refuses"
    );
    assert_eq!(
        held(TABLE_DEPTH, stated),
        Ok(stated),
        "the table is admitted at its deepest level"
    );
    assert_eq!(
        held(TABLE_DEPTH - 1, stated),
        Err(StructureError::SyntaxDepthExceeded {
            limit: TABLE_DEPTH - 1
        }),
        "one level shallower refuses"
    );
}

/// Current Kotlin parses whole, and each row states its structures.
#[test]
fn current_kotlin_syntax_reads_whole() {
    for (label, source, expected) in CURRENT_SYNTAX {
        assert!(
            pedant_syntax::tree_sitter::parse_bound(source, LANGUAGE)
                .is_some_and(|parsed| !parsed.has_errors()),
            "{label} parses with no error node"
        );
        assert_inventory(source, expected);
    }
}
