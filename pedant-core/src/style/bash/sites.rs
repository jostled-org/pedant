//! The checks that judge one site each: what Bash can say that Rust has no
//! word for.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::bash::{BashSite, BashSiteKind};
use crate::style::common;
use crate::violation::{Violation, ViolationType};

/// Judge each site. A file that turns on `errexit` stops at a failed `cd`
/// itself, so its `cd` sites are no finding.
pub(super) fn check_sites(
    sites: &[BashSite],
    sets_errexit: bool,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    common::check_sites(sites, fp, violations, |kind| {
        judgment(kind, sets_errexit, config)
    });
}

/// The check that reports a site, and what it says after the site's spelling.
/// `None` when the check is off, or has nothing to say about this one.
fn judgment(
    kind: BashSiteKind,
    sets_errexit: bool,
    config: &CheckConfig,
) -> Option<(ViolationType, &'static str)> {
    let (enabled, violation_type, advice) = match kind {
        BashSiteKind::HiddenFailure => (
            config.check_hidden_failure,
            ViolationType::HiddenFailure,
            "can fail for any reason and the script goes on, accept only the status you expect, test first, state both outcomes with `if`, log it, or let it fail",
        ),
        BashSiteKind::UntestedCd => (
            config.check_unchecked_cd && !sets_errexit,
            ViolationType::UncheckedCd,
            "can fail and leave the script in the wrong directory, add `|| exit` or `|| return`, use a subshell with `&&`, use the command's own directory option, or give absolute paths",
        ),
    };
    enabled.then_some((violation_type, advice))
}
