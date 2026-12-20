//! One style entry for every language but Rust, chosen by the file's path.

use crate::check_config::CheckConfig;
use crate::ir::{FnFingerprint, LineRange};
use crate::violation::Violation;

/// What one pass over a source that is not Rust finds.
#[derive(Debug, Default)]
pub struct SourceAnalysis {
    /// Its style violations, in source order.
    pub violations: Box<[Violation]>,
    /// The structural fingerprint of each of its functions.
    pub fn_fingerprints: Box<[FnFingerprint]>,
    /// The lines that no check judged, because the grammar could not read
    /// them. Only a Bash source has any: a source in another language is
    /// refused whole.
    pub unread: Box<[LineRange]>,
}

/// Why a source could not be judged: its grammar could not read it whole.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceStyleError {
    /// A script, or a region of a Svelte component.
    #[cfg(feature = "script-checks")]
    #[error(transparent)]
    Script(#[from] crate::ir::script::ScriptParseError),
    /// A Go source.
    #[cfg(feature = "go-checks")]
    #[error(transparent)]
    Go(#[from] crate::ir::go::GoParseError),
    /// A Python source.
    #[cfg(feature = "python-checks")]
    #[error(transparent)]
    Python(#[from] crate::ir::python::PythonParseError),
    /// A Kotlin source.
    #[cfg(feature = "kotlin-checks")]
    #[error(transparent)]
    Kotlin(#[from] crate::ir::kotlin::KotlinParseError),
}

/// Judge the style of a file in the language its path names.
///
/// A `.svelte` path is a component, a JavaScript or TypeScript path is a
/// script, a `.go` path is Go, a `.py` path is Python, a `.sh`, `.bash`, or `.zsh` path
/// is Bash, and a `.kt` or `.kts` path is Kotlin. A path with no extension is
/// named by its shebang. `None` for a file in any other language, or in one
/// whose checks this build leaves out. Rust is judged by
/// [`analyze`](super::analyze()).
pub fn analyze_source_style(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Option<Result<SourceAnalysis, SourceStyleError>> {
    #[cfg(feature = "script-checks")]
    if let Some(judged) = super::script::judge_by_path(file_path, source, config) {
        return Some(judged.map_err(SourceStyleError::from));
    }
    let path = std::path::Path::new(file_path);
    match pedant_syntax::detect_language(path, source)? {
        #[cfg(feature = "go-checks")]
        pedant_types::Language::Go => {
            Some(super::go::judge(file_path, source, config).map_err(SourceStyleError::from))
        }
        #[cfg(feature = "python-checks")]
        pedant_types::Language::Python => {
            Some(super::python::judge(file_path, source, config).map_err(SourceStyleError::from))
        }
        #[cfg(feature = "bash-checks")]
        pedant_types::Language::Bash => {
            Some(Ok(super::bash::analyze_bash(file_path, source, config)))
        }
        #[cfg(feature = "kotlin-checks")]
        pedant_types::Language::Kotlin => {
            Some(super::kotlin::judge(file_path, source, config).map_err(SourceStyleError::from))
        }
        _ => None,
    }
}
