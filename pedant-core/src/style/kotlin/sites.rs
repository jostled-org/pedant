//! The checks that judge one site each: what Kotlin can say that Rust has no
//! word for.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::kotlin::{
    CatchClause, CaughtType, KotlinSite, KotlinSiteKind, is_gradle_test_source, is_kotlin_script,
};
use crate::style::common::emit_violation;
use crate::violation::{Violation, ViolationType};

/// What the file's path says about its code.
#[derive(Debug, Clone, Copy)]
struct Place {
    in_tests: bool,
    in_script: bool,
}

impl Place {
    fn of(path: &str) -> Self {
        Self {
            in_tests: is_gradle_test_source(path),
            in_script: is_kotlin_script(path),
        }
    }

    /// Whether a `runBlocking` call that runs `outside_functions` or not is
    /// one that may block: a test's, or a script's main program.
    fn may_block(self, outside_functions: bool) -> bool {
        self.in_tests || (self.in_script && outside_functions)
    }
}

pub(super) fn check_sites(
    sites: &[KotlinSite],
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    let place = Place::of(fp);
    for site in sites {
        if let Some((violation_type, advice)) = judgment(site.kind, place, config) {
            let message = format!("`{}` {advice}", site.detail);
            emit_violation(violations, fp, site.span, violation_type, message);
        }
    }
}

/// The check that reports a site, and what it says after the site's spelling.
/// `None` when the check is off, or has nothing to say about this one.
fn judgment(
    kind: KotlinSiteKind,
    place: Place,
    config: &CheckConfig,
) -> Option<(ViolationType, &'static str)> {
    let (enabled, violation_type, advice) = match kind {
        KotlinSiteKind::CatchClause(clause) => return clause_verdict(clause, config),
        KotlinSiteKind::NotNullAssertion => (
            config.check_not_null_assertion,
            ViolationType::NotNullAssertion,
            "throws when the value is null, handle the null with `?:` or `?.let`, or name the assumption with `requireNotNull`",
        ),
        KotlinSiteKind::ThrowWithoutCause => (
            config.check_dropped_exception_cause,
            ViolationType::DroppedExceptionCause,
            "is thrown without the caught exception, pass it as the cause or rethrow the original",
        ),
        KotlinSiteKind::SuspendedRunCatching => (
            config.check_swallowed_cancellation,
            ViolationType::SwallowedCancellation,
            "in suspend code catches cancellation too, use a `try` that rethrows `CancellationException` or catches a narrower type",
        ),
        KotlinSiteKind::UnownedScope => (
            config.check_unstructured_coroutine,
            ViolationType::UnstructuredCoroutine,
            "starts work outside the scope of this code, use `coroutineScope { }` in a suspend function or the scope of the object that owns the work",
        ),
        KotlinSiteKind::RunBlockingCall { outside_functions } => (
            config.check_run_blocking && !place.may_block(outside_functions),
            ViolationType::RunBlocking,
            "holds its thread until the coroutine ends, make the caller `suspend` or launch in the owning scope",
        ),
        KotlinSiteKind::DispatcherReference => (
            config.check_hardcoded_dispatcher,
            ViolationType::HardcodedDispatcher,
            "is fixed where it is used, inject the dispatcher or make it a default parameter",
        ),
        KotlinSiteKind::ExposedMutableProperty => (
            config.check_exposed_mutable_state && !place.in_script,
            ViolationType::ExposedMutableState,
            "lets any caller change it, keep it private behind a read-only view or return a read-only copy",
        ),
        KotlinSiteKind::MutableDataClassProperty => (
            config.check_mutable_data_class,
            ViolationType::MutableDataClass,
            "is a `var` that `equals` and `hashCode` read, use `val` and `copy()` or a plain class",
        ),
        KotlinSiteKind::UnannotatedLateinit => (
            config.check_lateinit_usage && !place.in_tests,
            ViolationType::LateinitUsage,
            "is `lateinit`, so an early read throws: take it in the constructor, use `by lazy`, or make it nullable",
        ),
        KotlinSiteKind::NestedScopeFunctions => (
            config.check_nested_scope_function,
            ViolationType::NestedScopeFunction,
            "holds another scope function in its lambda, name the intermediate value or extract a function",
        ),
        KotlinSiteKind::TupleDeclaration => (
            config.check_tuple_return && !place.in_script,
            ViolationType::TupleReturn,
            "is declared as a tuple, whose parts have no names: return a named data class or split it",
        ),
        KotlinSiteKind::OnlyExtensions => (
            config.check_extension_dump_file,
            ViolationType::ExtensionDumpFile,
            "extensions are all this file holds, move each beside its client or into the type",
        ),
    };
    enabled.then_some((violation_type, advice))
}

/// The one verdict a `catch` clause gets: the first, in this order, whose check
/// is on and whose pattern it matches. A clause in suspend context is never
/// told to narrow its type, because what it must not catch there is
/// cancellation.
fn clause_verdict(
    clause: CatchClause,
    config: &CheckConfig,
) -> Option<(ViolationType, &'static str)> {
    let verdicts = [
        (
            config.check_swallowed_cancellation && swallows_cancellation(clause),
            ViolationType::SwallowedCancellation,
            "caught in suspend code swallows cancellation, rethrow `CancellationException`, call `ensureActive()`, or catch a narrower type",
        ),
        (
            config.check_swallowed_exception && clause.is_empty,
            ViolationType::SwallowedException,
            "is caught and dropped, handle it, narrow it and rethrow the rest, or let it propagate",
        ),
        (
            config.check_generic_catch && hides_every_failure(clause),
            ViolationType::GenericCatch,
            "covers programming errors too, catch the type the call throws or let it propagate",
        ),
    ];
    verdicts
        .into_iter()
        .find_map(|(applies, violation_type, advice)| applies.then_some((violation_type, advice)))
}

/// Whether a cancelled coroutine would go on past the clause. `ensureActive`
/// throws when the coroutine is cancelled, and so stops it as a `throw` does.
fn swallows_cancellation(clause: CatchClause) -> bool {
    let catches_it = match clause.caught {
        CaughtType::Cancellation => true,
        CaughtType::Everything | CaughtType::IllegalState => !clause.after_cancellation,
        CaughtType::Other => false,
    };
    clause.in_suspend && catches_it && !clause.throws && !clause.ensures_active
}

/// Whether the clause handles whatever went wrong as one failure.
fn hides_every_failure(clause: CatchClause) -> bool {
    clause.caught == CaughtType::Everything
        && !clause.in_suspend
        && !clause.is_empty
        && !clause.throws
}
