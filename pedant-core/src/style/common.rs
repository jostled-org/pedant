use std::sync::Arc;

use crate::ir::IrSpan;
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks"
))]
use crate::ir::Site;
use crate::violation::{Severity, Violation, ViolationType};

/// Emit a single `Deny`-severity violation with the given metadata.
pub(super) fn emit_violation(
    violations: &mut Vec<Violation>,
    fp: &Arc<str>,
    span: IrSpan,
    violation_type: ViolationType,
    message: impl Into<Box<str>>,
) {
    violations.push(Violation::new(
        violation_type,
        Arc::clone(fp),
        span.line,
        span.column + 1,
        message,
    ));
}

/// Emit a single violation at the given severity.
pub(super) fn emit_violation_with_severity(
    violations: &mut Vec<Violation>,
    fp: &Arc<str>,
    span: IrSpan,
    violation_type: ViolationType,
    message: impl Into<Box<str>>,
    severity: Severity,
) {
    violations.push(
        Violation::new(
            violation_type,
            Arc::clone(fp),
            span.line,
            span.column + 1,
            message,
        )
        .with_severity(severity),
    );
}

/// Report each of `sites` that `judgment` gives a check and its advice for. The
/// message names the site's spelling, then the advice.
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks"
))]
pub(super) fn check_sites<K: Copy>(
    sites: &[Site<K>],
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
    judgment: impl Fn(K) -> Option<(ViolationType, &'static str)>,
) {
    for site in sites {
        if let Some((violation_type, advice)) = judgment(site.kind) {
            let message = format!("`{}` {advice}", site.detail);
            emit_violation(violations, fp, site.span, violation_type, message);
        }
    }
}
