//! The orchestrating entry points: analyze one source, find the project
//! around it, and judge a script's or a component's style.

mod analyze;
mod discovery;
mod error;
#[cfg(feature = "script-checks")]
mod script;

pub use analyze::{
    analyze, analyze_build_script, analyze_build_script_with_shape, analyze_with_build_script,
    analyze_with_shape, determine_analysis_tier, lint_file, lint_str,
};
pub use discovery::{discover_build_script, discover_crate_root, discover_workspace_root};
pub use error::{AnalyzeError, LintError};
#[cfg(feature = "script-checks")]
pub use script::{analyze_component, analyze_script, analyze_script_style};
