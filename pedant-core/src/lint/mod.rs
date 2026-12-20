//! The orchestrating entry points: analyze one source, find the project
//! around it, and judge the style of a script, a component, or a Kotlin file.

mod analyze;
mod discovery;
mod error;
#[cfg(feature = "kotlin-checks")]
mod kotlin;
#[cfg(feature = "script-checks")]
mod script;
#[cfg(any(feature = "kotlin-checks", feature = "script-checks"))]
mod source;

pub use analyze::{
    analyze, analyze_build_script, analyze_build_script_with_shape, analyze_with_build_script,
    analyze_with_shape, determine_analysis_tier, lint_file, lint_str,
};
pub use discovery::{discover_build_script, discover_crate_root, discover_workspace_root};
pub use error::{AnalyzeError, LintError};
#[cfg(feature = "kotlin-checks")]
pub use kotlin::analyze_kotlin;
#[cfg(feature = "script-checks")]
// A glob, because naming a deprecated item in its own re-export is a use of it.
pub use script::*;
#[cfg(any(feature = "kotlin-checks", feature = "script-checks"))]
pub use source::{SourceStyleError, analyze_source_style};
