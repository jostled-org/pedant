//! Parameter count, body length, and class method count, judged against the
//! thresholds the Rust checks of the same codes read.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::script::{ScriptClass, ScriptFunction};
use crate::style::common::emit_violation;
use crate::style::size::long_body_message;
use crate::violation::{Violation, ViolationType};

/// Each function with too many parameters or too long a body.
pub(super) fn check_functions(
    functions: &[ScriptFunction],
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    for function in functions {
        if config.check_high_param_count && function.param_count > config.max_params {
            emit_violation(
                violations,
                fp,
                function.span,
                ViolationType::HighParamCount,
                format!(
                    "`{}` has {} parameters (limit: {}), group them into an options object",
                    function.name, function.param_count, config.max_params
                ),
            );
        }
        if config.check_long_function_body
            && function.body_line_count > config.max_function_body_lines
        {
            emit_violation(
                violations,
                fp,
                function.span,
                ViolationType::LongFunctionBody,
                long_body_message(&function.name, function.body_line_count, config),
            );
        }
    }
}

/// Each class with more methods than the ceiling. A forwarder counts only
/// when `count_forwarders` asks for it, as for a Rust type.
pub(super) fn check_classes(
    classes: Box<[ScriptClass]>,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    if !config.check_high_method_count {
        return;
    }
    for class in classes {
        let count = match config.count_forwarders {
            true => class.method_count,
            false => class.method_count.saturating_sub(class.forwarder_count),
        };
        if count > config.max_methods {
            let message = format!(
                "`{}` has {count} methods (limit: {}), split its responsibilities into focused classes",
                class.name, config.max_methods
            );
            emit_violation(
                violations,
                fp,
                class.span,
                ViolationType::HighMethodCount {
                    type_name: class.name,
                },
                message,
            );
        }
    }
}
