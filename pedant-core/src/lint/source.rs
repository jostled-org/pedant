//! One style entry for every language but Rust, chosen by the file's path.

use crate::check_config::CheckConfig;
use crate::violation::Violation;

/// Why a source could not be judged: its grammar could not read it whole.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceStyleError {
    /// A script, or a region of a Svelte component.
    #[cfg(feature = "script-checks")]
    #[error(transparent)]
    Script(#[from] crate::ir::script::ScriptParseError),
    /// A Kotlin source.
    #[cfg(feature = "kotlin-checks")]
    #[error(transparent)]
    Kotlin(#[from] crate::ir::kotlin::KotlinParseError),
}

/// Judge the style of a file in the language its path names.
///
/// A `.svelte` path is a component, a JavaScript or TypeScript path is a
/// script, and a `.kt` or `.kts` path is Kotlin. A path with no extension is
/// named by its shebang. `None` for a file in any other language, or in one
/// whose checks this build leaves out. Rust is judged by
/// [`analyze`](super::analyze()).
pub fn analyze_source_style(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Option<Result<Box<[Violation]>, SourceStyleError>> {
    #[cfg(feature = "script-checks")]
    if let Some(judged) = super::script::analyze_by_path(file_path, source, config) {
        return Some(judged.map_err(SourceStyleError::from));
    }
    #[cfg(feature = "kotlin-checks")]
    if let Some(judged) = super::kotlin::analyze_by_path(file_path, source, config) {
        return Some(judged.map_err(SourceStyleError::from));
    }
    None
}
