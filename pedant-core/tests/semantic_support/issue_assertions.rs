//! The assertion the detector cases share: how many findings of one kind one
//! function reports in one issue list.
//!
//! Stated once, so every detector row reads a summary the same way.
use pedant_core::SemanticFileAnalysis;
use pedant_core::ir::DataFlowKind;

/// Which of a function summary's three issue lists a row reads.
pub(crate) enum IssueCategory {
    /// Dead stores, discarded results, and the rest of the quality set.
    Quality,
    /// Repeated calls, clones, allocations, and collects.
    Performance,
    /// Locks and spawns.
    Concurrency,
}

/// Assert that the function at `path` produces exactly `expected` findings of
/// `kind` in the given issue category. Panics with a descriptive message on
/// mismatch.
pub(crate) fn assert_function_issue_count(
    analysis: &SemanticFileAnalysis,
    path: &str,
    category: IssueCategory,
    kind: DataFlowKind,
    expected: usize,
) {
    let summary = analysis
        .function(path)
        .unwrap_or_else(|| panic!("should find {path}"));
    let facts = match category {
        IssueCategory::Quality => summary.quality_issues(),
        IssueCategory::Performance => summary.performance_issues(),
        IssueCategory::Concurrency => summary.concurrency_issues(),
    };
    let matched: Vec<_> = facts.iter().filter(|f| f.kind == kind).collect();
    assert_eq!(
        matched.len(),
        expected,
        "expected {expected} {kind:?} in {path}(), got: {matched:?}"
    );
}
