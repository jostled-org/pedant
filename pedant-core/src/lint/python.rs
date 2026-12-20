//! The style entry for Python. Capability detection for these files belongs to
//! `pedant-lang`; this judges style alone.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::python::{PythonParseError, extract_python};
use crate::violation::Violation;

use super::source::SourceAnalysis;

/// Run the style checks over one Python source.
///
/// A source the grammar cannot read whole is refused rather
/// than judged on a recovered tree.
pub fn analyze_python(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Result<Box<[Violation]>, PythonParseError> {
    judge(file_path, source, config).map(|analysis| analysis.violations)
}

pub(super) fn judge(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Result<SourceAnalysis, PythonParseError> {
    let facts = extract_python(source)?;
    let file_path: Arc<str> = Arc::from(file_path);
    Ok(SourceAnalysis {
        fn_fingerprints: facts.fingerprints(),
        violations: crate::style::check_python(&file_path, facts, config).into_boxed_slice(),
        unread: Box::new([]),
    })
}
