//! The orchestrating entry points: analyze one source, find the project
//! around it, and judge the style of a source in another language.

mod analyze;
#[cfg(feature = "bash-checks")]
mod bash;
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
mod classify_file;
mod discovery;
mod error;
#[cfg(feature = "go-checks")]
mod go;
#[cfg(feature = "kotlin-checks")]
mod kotlin;
#[cfg(feature = "python-checks")]
mod python;
#[cfg(feature = "script-checks")]
mod script;
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
mod source;

pub use analyze::{
    analyze, analyze_build_script, analyze_build_script_with_shape, analyze_with_build_script,
    analyze_with_shape, determine_analysis_tier, lint_file, lint_str,
};
#[cfg(feature = "bash-checks")]
pub use bash::analyze_bash;
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
pub use classify_file::classify_file;
pub use discovery::{discover_build_script, discover_crate_root, discover_workspace_root};
pub use error::{AnalyzeError, LintError};
#[cfg(feature = "go-checks")]
pub use go::analyze_go;
#[cfg(feature = "kotlin-checks")]
pub use kotlin::analyze_kotlin;
#[cfg(feature = "python-checks")]
pub use python::analyze_python;
#[cfg(feature = "script-checks")]
// A glob, because naming a deprecated item in its own re-export is a use of it.
pub use script::*;
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
pub use source::{SourceAnalysis, SourceStyleError, analyze_source_style};
