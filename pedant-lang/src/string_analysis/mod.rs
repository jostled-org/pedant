//! Language-agnostic string literal analysis helpers.

mod c_family;
mod evidence;
mod findings;
mod heredoc;
mod kotlin;
mod literal;
mod quoted;
mod validation;

pub(crate) use c_family::{scan_go_string_literals, scan_js_string_literals};
pub(crate) use findings::{
    EndpointLiterals, anywhere, detect_call_sites, detect_string_literal_findings,
    is_shell_command_boundary, matches_module_prefix,
};
pub(crate) use kotlin::{kotlin_code_view, scan_kotlin_string_literals};
pub(crate) use quoted::{QuotedDialect, scan_string_literals};
