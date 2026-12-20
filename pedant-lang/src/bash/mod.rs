//! Bash capability detection.
//!
//! Scoped to install/build scripts and explicitly analyzed shell entrypoints.
//! `cat` and `$()` are excluded per spec — too noisy for broad shell scanning.
//!
//! When the `ts-bash` feature is enabled, command detection uses tree-sitter
//! for structured AST extraction. This identifies command nodes directly rather
//! than relying on word-boundary heuristics. Falls back to regex when disabled.

mod commands;
mod expansion;
mod patterns;
mod runtime_code;
mod scan;
mod shell_input;

pub(crate) use patterns::{
    DYNAMIC_CODE_COMMAND_PATTERNS, NETWORK_COMMAND_PATTERNS, PROCESS_EXEC_COMMAND_PATTERNS,
};
pub(crate) use runtime_code::detect_recipe_runtime_code;
pub(crate) use scan::{analyze, detect_commands_with_patterns};
