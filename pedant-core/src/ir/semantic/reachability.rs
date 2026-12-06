//! Call graph reachability analysis.
//!
//! Computes which function definitions are transitively reachable from
//! public entry points. A call reaches the definition rust-analyzer resolves
//! it to, never every definition that shares the callee's name: a private
//! method stays unreachable when only a public namesake is called. Function
//! entries, their targets, and their calls are precomputed by `FnContext` and
//! assembled in `SemanticFileAnalysis::build`; this module provides the
//! reachability computation and line-level lookup.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::common::{Callee, FnEntry, FnSpans, FnTarget};

/// Compute the indices of the definitions reachable from entry points.
///
/// `entries` and `targets` are index-aligned; each call pairs the index of
/// the definition that makes it with the function it resolves to.
pub(super) fn reachable_definitions(
    entries: &[FnEntry],
    targets: &[FnTarget],
    calls: &[(usize, Callee)],
) -> BTreeSet<usize> {
    let edges = call_edges(targets, calls);

    let mut visited: BTreeSet<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.is_entry_point)
        .map(|(index, _)| index)
        .collect();
    let mut queue: VecDeque<usize> = visited.iter().copied().collect();

    while let Some(current) = queue.pop_front() {
        let Some(callees) = edges.get(&current) else {
            continue;
        };
        for &callee in callees.iter().filter(|&&callee| visited.insert(callee)) {
            queue.push_back(callee);
        }
    }

    visited
}

/// Each caller's callee definitions, by index.
fn call_edges(targets: &[FnTarget], calls: &[(usize, Callee)]) -> BTreeMap<usize, Vec<usize>> {
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, target) in targets.iter().enumerate() {
        by_name.entry(&target.name).or_default().push(index);
    }

    let mut edges: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (caller, callee) in calls {
        let Some(candidates) = by_name.get(&*callee.name) else {
            continue;
        };
        let reached = candidates.iter().copied().filter(|&index| {
            targets
                .get(index)
                .is_some_and(|target| target.answers(callee))
        });
        edges.entry(*caller).or_default().extend(reached);
    }
    edges
}

/// Check whether a single line falls within a reachable definition: the
/// innermost definition whose span holds the line answers for it.
pub(super) fn is_line_in_reachable_fn(
    spans: &FnSpans,
    reachable: &BTreeSet<usize>,
    line: usize,
) -> bool {
    spans
        .innermost(line)
        .is_some_and(|index| reachable.contains(&index))
}
