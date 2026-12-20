//! The style entry for Kotlin. Capability detection for these files belongs to
//! `pedant-lang`; this judges style alone.

use std::path::Path;
use std::sync::Arc;

use pedant_types::Language;

use crate::check_config::CheckConfig;
use crate::ir::kotlin::{KotlinParseError, extract_kotlin};
use crate::violation::Violation;

/// Run the style checks over one Kotlin source.
///
/// A source the grammar cannot read whole is refused rather than judged on a
/// recovered tree.
pub fn analyze_kotlin(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Result<Box<[Violation]>, KotlinParseError> {
    let facts = extract_kotlin(source)?;
    let file_path: Arc<str> = Arc::from(file_path);
    Ok(crate::style::check_kotlin(&file_path, facts, config).into_boxed_slice())
}

/// Judge the style of a file its path, or its shebang, names as Kotlin. `None`
/// for any other file.
pub(super) fn analyze_by_path(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Option<Result<Box<[Violation]>, KotlinParseError>> {
    let language = pedant_syntax::detect_language(Path::new(file_path), source)?;
    (language == Language::Kotlin).then(|| analyze_kotlin(file_path, source, config))
}
