//! The style entry for Bash. Capability detection for these files belongs to
//! `pedant-lang`; this judges style alone.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::bash::extract_bash;

use super::source::SourceAnalysis;

/// Run the style checks over one Bash source.
///
/// Bash is never refused. A top-level statement the grammar cannot read whole
/// gives no violation, and its lines come back in
/// [`unread`](SourceAnalysis::unread).
pub fn analyze_bash(file_path: &str, source: &str, config: &CheckConfig) -> SourceAnalysis {
    let facts = extract_bash(source);
    let file_path: Arc<str> = Arc::from(file_path);
    let fn_fingerprints = facts.fingerprints();
    let unread = facts.unread.clone();
    SourceAnalysis {
        fn_fingerprints,
        violations: crate::style::check_bash(&file_path, facts, config).into_boxed_slice(),
        unread,
    }
}
