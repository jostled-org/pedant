//! One capability path written in two callables belongs to both.
//!
//! A submodule of `tests/capability.rs`, reached through a `#[path]` attribute
//! and not a test root of its own: this directory carries no `main.rs`, so cargo
//! declares no test executable for it.

use pedant_types::{Capability, CapabilitySymbolKind, SymbolAttributionStatus};

use crate::symbol_expectations::{
    ExpectedFinding, ExpectedSymbol, FactFamily, analysis_of, assert_flat_sequence_is_exact,
    assert_symbols_are_exactly_derived,
};

const REPEATED_PATH_FILE: &str = "repeated_path.rs";

/// Two functions that each call `std::fs::write`.
const REPEATED_PATH_SOURCE: &str = r#"pub fn save() {
    let _ = std::fs::write("a", "x");
}

pub fn backup() {
    let _ = std::fs::write("b", "y");
}
"#;

const SAVE: ExpectedSymbol = ExpectedSymbol {
    kind: CapabilitySymbolKind::Function,
    name: "save",
    line: 1,
    column: 8,
};

const BACKUP: ExpectedSymbol = ExpectedSymbol {
    kind: CapabilitySymbolKind::Function,
    name: "backup",
    line: 5,
    column: 8,
};

const REPEATED_PATH_EXPECTED: &[ExpectedFinding] = &[
    ExpectedFinding {
        family: FactFamily::Expression,
        capability: Capability::FileWrite,
        line: 2,
        column: 13,
        evidence: "std::fs::write",
        owner: Some(SAVE),
    },
    ExpectedFinding {
        family: FactFamily::Expression,
        capability: Capability::FileWrite,
        line: 6,
        column: 13,
        evidence: "std::fs::write",
        owner: Some(BACKUP),
    },
];

/// A complete attribution gives each callable the capability its own body
/// uses, even when an earlier callable already wrote the same path.
#[test]
fn rust_repeated_expression_path_is_owned_by_each_callable() {
    let analysis = analysis_of(REPEATED_PATH_FILE, REPEATED_PATH_SOURCE);
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Complete,
        "a parsed Rust source states a complete callable inventory"
    );
    assert_flat_sequence_is_exact(&analysis, REPEATED_PATH_FILE, REPEATED_PATH_EXPECTED);
    assert_symbols_are_exactly_derived(&analysis, REPEATED_PATH_FILE, REPEATED_PATH_EXPECTED);
}

/// One function that calls `std::fs::write` twice.
const REPEATED_IN_ONE_CALLABLE_SOURCE: &str = r#"pub fn save() {
    let _ = std::fs::write("a", "x");
    let _ = std::fs::write("b", "y");
}
"#;

const REPEATED_IN_ONE_CALLABLE_EXPECTED: &[ExpectedFinding] = &[
    ExpectedFinding {
        family: FactFamily::Expression,
        capability: Capability::FileWrite,
        line: 2,
        column: 13,
        evidence: "std::fs::write",
        owner: Some(SAVE),
    },
    ExpectedFinding {
        family: FactFamily::Expression,
        capability: Capability::FileWrite,
        line: 3,
        column: 13,
        evidence: "std::fs::write",
        owner: Some(SAVE),
    },
];

/// A path written again at another position is another piece of evidence,
/// even inside one callable: each position keeps its finding.
#[test]
fn rust_repeated_expression_path_in_one_callable_keeps_each_position() {
    let analysis = analysis_of(REPEATED_PATH_FILE, REPEATED_IN_ONE_CALLABLE_SOURCE);
    assert_flat_sequence_is_exact(
        &analysis,
        REPEATED_PATH_FILE,
        REPEATED_IN_ONE_CALLABLE_EXPECTED,
    );
    assert_symbols_are_exactly_derived(
        &analysis,
        REPEATED_PATH_FILE,
        REPEATED_IN_ONE_CALLABLE_EXPECTED,
    );
}
