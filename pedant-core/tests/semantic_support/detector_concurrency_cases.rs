//! Concurrency detectors: locks held across an await, inconsistent lock
//! ordering, and unobserved spawns.
use pedant_core::ir::DataFlowKind;

use crate::fixtures::{dataflow_file_analysis, dataflow_source, line_of};
use crate::issue_assertions::{IssueCategory, assert_function_issue_count};

// --- Concurrency: lock across await detection ---

/// Lock guard held across await point — direct.
#[test]
fn test_lock_across_await_direct() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "lock_across_await_direct",
        IssueCategory::Concurrency,
        DataFlowKind::LockAcrossAwait,
        1,
    );
}

/// Lock guard held across async function call — cross-function.
#[test]
fn test_lock_across_await_cross_function() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "lock_across_await_cross_fn",
        IssueCategory::Concurrency,
        DataFlowKind::LockAcrossAwait,
        1,
    );
}

/// Lock guard dropped before await — safe pattern, not flagged.
#[test]
fn test_lock_dropped_before_await_not_flagged() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "lock_dropped_before_await",
        IssueCategory::Concurrency,
        DataFlowKind::LockAcrossAwait,
        0,
    );
}

/// An await that completes before the lock is taken holds no guard.
#[test]
fn test_await_before_lock_not_flagged() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "await_before_lock",
        IssueCategory::Concurrency,
        DataFlowKind::LockAcrossAwait,
        0,
    );
}

// --- Concurrency: inconsistent lock ordering ---

/// Inconsistent lock ordering across lock_order_a and lock_order_b.
#[test]
fn test_inconsistent_lock_order_detected() {
    let analysis = dataflow_file_analysis();
    let findings: Vec<_> = analysis
        .data_flows()
        .iter()
        .filter(|f| f.kind == DataFlowKind::InconsistentLockOrder)
        .collect();
    assert!(
        !findings.is_empty(),
        "should find inconsistent lock ordering across lock_order_a/lock_order_b, got: {findings:?}"
    );
}

/// Consistent lock ordering — not flagged.
#[test]
fn test_consistent_lock_order_not_flagged() {
    let analysis = dataflow_file_analysis();
    // The finding should reference lock_order_a and lock_order_b (inconsistent pair).
    // lock_order_consistent and lock_order_a have the same ordering — no finding between them.
    let findings: Vec<_> = analysis
        .data_flows()
        .iter()
        .filter(|f| {
            f.kind == DataFlowKind::InconsistentLockOrder
                && f.message.contains("lock_order_consistent")
        })
        .collect();
    assert!(
        findings.is_empty(),
        "should find no inconsistent ordering involving lock_order_consistent, got: {findings:?}"
    );
}

// --- Concurrency: unobserved spawn detection ---

/// UnobservedSpawn: std::thread::spawn as statement — detected.
#[test]
fn test_unobserved_thread_spawn_detected() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "unobserved_thread_spawn",
        IssueCategory::Concurrency,
        DataFlowKind::UnobservedSpawn,
        1,
    );
}

/// UnobservedSpawn: let _ = std::thread::spawn — detected.
#[test]
fn test_unobserved_thread_spawn_let_underscore_detected() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "unobserved_thread_spawn_let_underscore",
        IssueCategory::Concurrency,
        DataFlowKind::UnobservedSpawn,
        1,
    );
}

/// Observed spawn: JoinHandle bound and used — not flagged.
#[test]
fn test_observed_thread_spawn_not_flagged() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "observed_thread_spawn",
        IssueCategory::Concurrency,
        DataFlowKind::UnobservedSpawn,
        0,
    );
}

/// Custom spawn function — not std::thread, not flagged.
#[test]
fn test_custom_spawn_not_flagged() {
    let analysis = dataflow_file_analysis();
    assert_function_issue_count(
        &analysis,
        "custom_spawn",
        IssueCategory::Concurrency,
        DataFlowKind::UnobservedSpawn,
        0,
    );
}

/// Two methods that share a name are two functions: `ForwardLocker::acquire`
/// takes `left` then `right`, `ReverseLocker::acquire` takes them in reverse,
/// and the file reports the inconsistent order.
#[test]
fn test_inconsistent_lock_order_across_same_named_methods_detected() {
    let analysis = dataflow_file_analysis();
    let findings: Vec<_> = analysis
        .data_flows()
        .iter()
        .filter(|f| {
            f.kind == DataFlowKind::InconsistentLockOrder
                && f.message.contains("`left`")
                && f.message.contains("`right`")
        })
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "expected one inconsistent ordering of `left` and `right` across the two \
         `acquire` methods, got: {findings:?}"
    );
}

/// A guard taken between two awaits is held across the second only: one
/// finding, from the lock to the later await.
#[test]
fn test_lock_between_awaits_flags_only_the_later_await() {
    let analysis = dataflow_file_analysis();
    let source = dataflow_source();
    let lock_line = line_of(&source, "// taken between the awaits");
    let later_await_line = line_of(&source, "// the guard is live here");

    let summary = analysis
        .function("lock_between_awaits")
        .expect("should find lock_between_awaits");
    let spans: Vec<_> = summary
        .concurrency_issues()
        .iter()
        .filter(|f| f.kind == DataFlowKind::LockAcrossAwait)
        .map(|f| (f.source_span.line, f.sink_span.line))
        .collect();
    assert_eq!(
        spans,
        [(lock_line, later_await_line)],
        "expected one guard from line {lock_line} held across the await on line \
         {later_await_line}"
    );
}
