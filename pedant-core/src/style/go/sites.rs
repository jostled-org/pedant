//! The checks that judge one site each: what Go can say that Rust has no word
//! for.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::go::{GoSite, GoSiteKind};
use crate::style::common;
use crate::violation::{Violation, ViolationType};

pub(super) fn check_sites(
    sites: &[GoSite],
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    let in_tests = fp.ends_with("_test.go");
    common::check_sites(sites, fp, violations, |kind| {
        judgment(kind, in_tests, config)
    });
}

/// The check that reports a site, and what it says after the site's spelling.
/// `None` when the check is off, or has nothing to say about this one.
fn judgment(
    kind: GoSiteKind,
    in_tests: bool,
    config: &CheckConfig,
) -> Option<(ViolationType, &'static str)> {
    let (enabled, violation_type, advice) = match kind {
        GoSiteKind::DiscardedError => (
            config.check_discarded_error && !in_tests,
            ViolationType::DiscardedError,
            "may fail here and nothing records it, return the error wrapped with `%w`, handle it, or log it at the boundary that owns the policy",
        ),
        GoSiteKind::EndlessGoroutine => (
            config.check_unstoppable_goroutine && !in_tests,
            ViolationType::UnstoppableGoroutine,
            "loops with no way out, select on `ctx.Done()`, range over a channel that its owner closes, or run the loop in the caller",
        ),
        GoSiteKind::LibraryPanic => (
            config.check_library_panic && !in_tests,
            ViolationType::LibraryPanic,
            "ends the program of whoever calls this package, return an error, add a `Must` variant beside one that does, or check the value where it enters",
        ),
        GoSiteKind::StoredContext => (
            config.check_stored_context,
            ViolationType::StoredContext,
            "keeps a context after the call it belongs to, pass it as the first parameter of each method, or keep only a `CancelFunc`",
        ),
    };
    enabled.then_some((violation_type, advice))
}
