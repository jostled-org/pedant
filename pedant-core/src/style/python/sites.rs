//! The checks that judge one site each: what Python can say that Rust has no
//! word for.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::python::{ExceptClause, PythonSite, PythonSiteKind};
use crate::style::common;
use crate::violation::{Violation, ViolationType};

pub(super) fn check_sites(
    sites: &[PythonSite],
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    common::check_sites(sites, fp, violations, |kind| judgment(kind, config));
}

/// The check that reports a site, and what it says after the site's spelling.
/// `None` when the check is off, or has nothing to say about this one.
fn judgment(kind: PythonSiteKind, config: &CheckConfig) -> Option<(ViolationType, &'static str)> {
    let (enabled, violation_type, advice) = match kind {
        PythonSiteKind::Except(clause) => return clause_verdict(clause, config),
        PythonSiteKind::SuppressEverything => (
            config.check_generic_catch,
            ViolationType::GenericCatch,
            GENERIC,
        ),
        PythonSiteKind::RaiseWithoutCause => (
            config.check_dropped_exception_cause,
            ViolationType::DroppedExceptionCause,
            "is raised without the caught exception, add `from e`, or `from None` to hide it on purpose",
        ),
        PythonSiteKind::BlockingCall => (
            config.check_blocking_in_async,
            ViolationType::BlockingInAsync,
            "blocks the event loop, use an async library, `asyncio.to_thread`, or a plain `def`",
        ),
        PythonSiteKind::SharedMutableState => (
            config.check_mutable_module_state,
            ViolationType::MutableModuleState,
            "is module state that a function changes, pass it in, or keep it in a class that owns it",
        ),
    };
    enabled.then_some((violation_type, advice))
}

const GENERIC: &str =
    "covers programming errors too, catch the type the call raises, or let it propagate";

/// The one verdict an `except` clause gets. An empty clause is told that it
/// drops what it catches, and never that it catches too much.
fn clause_verdict(
    clause: ExceptClause,
    config: &CheckConfig,
) -> Option<(ViolationType, &'static str)> {
    match clause.is_empty {
        true => config.check_swallowed_exception.then_some((
            ViolationType::SwallowedException,
            "is caught and dropped, handle it, narrow it, use `contextlib.suppress` with the narrow type, or let it propagate",
        )),
        false => (config.check_generic_catch && clause.catches_everything && !clause.raises)
            .then_some((ViolationType::GenericCatch, GENERIC)),
    }
}
