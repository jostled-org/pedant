//! The semantic tier's loader, compiled only with the `semantic` feature.
//!
//! Nothing else names this module: a run reaches it through
//! `SemanticArgs::semantic_loader`, whose feature-less implementation returns
//! no loader at all, so no stub stands in for it.

use std::io::Write;
use std::time::Instant;

use pedant_core::SemanticContext;

use super::project::discover_requested_workspace_root;

/// Load the `SemanticContext` for the workspace that holds `files`.
///
/// Returns `None` (with a stderr warning) if no workspace is found or loading
/// fails, and the run falls back to syntactic analysis.
pub(crate) fn load_workspace_semantic<W: Write>(
    files: &[String],
    stderr: &mut W,
) -> Option<SemanticContext> {
    let root = match discover_requested_workspace_root(files) {
        Ok(Some(root)) => root,
        Ok(None) => {
            crate::report_error(
                stderr,
                format_args!(
                    "warning: --semantic: no Cargo.toml found, falling back to syntactic analysis"
                ),
            );
            return None;
        }
        Err(error) => {
            crate::report_error(
                stderr,
                format_args!("warning: --semantic: {error}; falling back to syntactic analysis"),
            );
            return None;
        }
    };

    let start = Instant::now();
    let ctx = SemanticContext::load(&root);
    let elapsed = start.elapsed();

    match ctx {
        Some(c) => {
            crate::report_error(
                stderr,
                format_args!(
                    "semantic: loaded workspace in {:.1}s",
                    elapsed.as_secs_f64()
                ),
            );
            Some(c)
        }
        None => {
            crate::report_error(
                stderr,
                format_args!(
                    "warning: --semantic: failed to load workspace at {}, falling back to syntactic analysis",
                    root.display()
                ),
            );
            None
        }
    }
}
