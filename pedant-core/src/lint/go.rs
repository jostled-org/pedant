//! The style entry for Go. Capability detection for these files belongs to
//! `pedant-lang`; this judges style alone.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::go::{GoParseError, extract_go, is_generated_go};
use crate::violation::Violation;

use super::source::SourceAnalysis;

/// Run the style checks over one Go source.
///
/// A file that says a program generated it has no style to judge, because an
/// edit to it is lost. A source the grammar cannot read whole is refused rather
/// than judged on a recovered tree.
pub fn analyze_go(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Result<Box<[Violation]>, GoParseError> {
    judge(file_path, source, config).map(|analysis| analysis.violations)
}

pub(super) fn judge(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Result<SourceAnalysis, GoParseError> {
    if is_generated_go(source) {
        return Ok(SourceAnalysis::default());
    }
    let facts = extract_go(source)?;
    let file_path: Arc<str> = Arc::from(file_path);
    Ok(SourceAnalysis {
        fn_fingerprints: facts.fingerprints(),
        violations: crate::style::check_go(&file_path, facts, config).into_boxed_slice(),
        unread: Box::new([]),
    })
}
