//! Every workspace, source text, and configuration the semantic cases read.
//!
//! Stated once. A case that built its own fixture could differ from its
//! neighbours in a second way and pass or fail for the wrong reason.
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use pedant_core::SemanticFileAnalysis;
use pedant_core::check_config::CheckConfig;
use pedant_core::ir;

use crate::semantic_context_fixture::TestSemanticContext;

pub(crate) fn load_semantic_context(root: &Path) -> Option<TestSemanticContext> {
    crate::semantic_context_fixture::load_semantic_context(root)
}

pub(crate) fn load_fresh_semantic_context(root: &Path) -> Option<TestSemanticContext> {
    crate::semantic_context_fixture::load_fresh_semantic_context(root)
}

pub(crate) fn fixture_workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("semantic_workspace")
}

pub(crate) fn fixture_lib_path() -> String {
    fixture_workspace_root()
        .join("src")
        .join("lib.rs")
        .to_string_lossy()
        .into_owned()
}

/// The fixture library's text beside the tree parsed from it.
pub(crate) struct Fixture {
    pub(crate) source: String,
    pub(crate) syntax: syn::File,
}

pub(crate) fn parse_fixture() -> Fixture {
    let lib_path = fixture_workspace_root().join("src").join("lib.rs");
    let source = std::fs::read_to_string(&lib_path).expect("fixture lib.rs should exist");
    let syntax = syn::parse_file(&source).expect("fixture should parse");
    Fixture { source, syntax }
}

pub(crate) fn dataflow_workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("dataflow_workspace")
}

pub(crate) fn dataflow_lib_path() -> String {
    dataflow_workspace_root()
        .join("src")
        .join("lib.rs")
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn fixture_source() -> String {
    let lib_path = fixture_workspace_root().join("src").join("lib.rs");
    std::fs::read_to_string(&lib_path).expect("fixture lib.rs should exist")
}

pub(crate) fn clone_in_loop_config() -> CheckConfig {
    CheckConfig {
        check_clone_in_loop: true,
        max_depth: 10,
        forbid_unsafe: false,
        ..CheckConfig::default()
    }
}

pub(crate) fn default_hasher_config() -> CheckConfig {
    CheckConfig {
        check_default_hasher: true,
        max_depth: 10,
        forbid_unsafe: false,
        ..CheckConfig::default()
    }
}

pub(crate) fn dataflow_source() -> String {
    let lib_path = dataflow_workspace_root().join("src").join("lib.rs");
    std::fs::read_to_string(&lib_path).expect("dataflow lib.rs should exist")
}

/// Load the dataflow fixture's file analysis (shared across tests).
pub(crate) fn dataflow_file_analysis() -> Arc<SemanticFileAnalysis> {
    static ANALYSIS: OnceLock<Arc<SemanticFileAnalysis>> = OnceLock::new();

    Arc::clone(ANALYSIS.get_or_init(|| {
        let root = dataflow_workspace_root();
        let context = load_semantic_context(&root).expect("dataflow workspace should load");
        let file = dataflow_lib_path();
        context
            .analyze_file(&file)
            .expect("should produce file analysis")
    }))
}

pub(crate) fn count_by_kind(
    facts: &[ir::DataFlowFact],
) -> std::collections::BTreeMap<Box<str>, usize> {
    let mut counts = std::collections::BTreeMap::new();
    for fact in facts {
        *counts
            .entry(format!("{:?}", fact.kind).into_boxed_str())
            .or_insert(0) += 1;
    }
    counts
}

/// The 1-based line of the one `source` line that contains `needle`.
///
/// A case names a line by its text rather than its number, so a fixture edit
/// above it cannot move the assertion onto a different line.
pub(crate) fn line_of(source: &str, needle: &str) -> usize {
    let lines: Box<[usize]> = source
        .lines()
        .enumerate()
        .filter(|(_, text)| text.contains(needle))
        .map(|(index, _)| index + 1)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "`{needle}` should mark exactly one fixture line, found {lines:?}"
    );
    lines[0]
}

/// The 1-based line of the one dataflow fixture line that contains `needle`.
pub(crate) fn dataflow_line(needle: &str) -> usize {
    line_of(&dataflow_source(), needle)
}
