//! Parameter count, body length, and method count, for each language that
//! states a callable and a type as plain counts. They read the thresholds the
//! Rust checks of the same codes read.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::IrSpan;
use crate::violation::{Violation, ViolationType};

use super::common::emit_violation;
use super::size::long_body_message;

/// What a finding says about the item it reports.
pub(in crate::style) struct Subject<'a> {
    /// Its name, as a message prints it.
    pub(in crate::style) name: &'a str,
    /// Where it starts.
    pub(in crate::style) span: IrSpan,
}

/// What the size checks read of a function in any language.
pub(in crate::style) trait FunctionExtent {
    /// The function itself.
    fn subject(&self) -> Subject<'_>;
    /// Its parameters.
    fn param_count(&self) -> usize;
    /// Lines from the first line of its body to the last; 0 with no body.
    fn body_line_count(&self) -> usize;
}

/// What the size checks read of a class or class-like type in any language.
#[cfg(any(
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
pub(in crate::style) trait TypeExtent {
    /// The type itself.
    fn subject(&self) -> Subject<'_>;
    /// The methods it is judged by.
    fn method_count(&self) -> usize;
    /// Those of its methods that only forward a call.
    fn forwarder_count(&self) -> usize;
    /// Its name, given up to the violation that reports it.
    fn into_name(self) -> Box<str>;
}

/// Each function with too many parameters or too long a body. `advice` says
/// what the language groups parameters into.
pub(in crate::style) fn check_functions<F: FunctionExtent>(
    functions: &[F],
    advice: &str,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    for function in functions {
        let Subject { name, span } = function.subject();
        if config.check_high_param_count && function.param_count() > config.max_params {
            emit_violation(
                violations,
                fp,
                span,
                ViolationType::HighParamCount,
                format!(
                    "`{}` has {} parameters (limit: {}), {advice}",
                    name,
                    function.param_count(),
                    config.max_params
                ),
            );
        }
        if config.check_long_function_body
            && function.body_line_count() > config.max_function_body_lines
        {
            emit_violation(
                violations,
                fp,
                span,
                ViolationType::LongFunctionBody,
                long_body_message(name, function.body_line_count(), config),
            );
        }
    }
}

/// Each type with more methods than the ceiling. A forwarder counts only when
/// `count_forwarders` asks for it, as for a Rust type. `parts` says what the
/// language splits one into.
#[cfg(any(
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
pub(in crate::style) fn check_types<T: TypeExtent>(
    types: Box<[T]>,
    parts: &str,
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    if !config.check_high_method_count {
        return;
    }
    for judged in types {
        let Subject { name, span } = judged.subject();
        let count = match config.count_forwarders {
            true => judged.method_count(),
            false => judged
                .method_count()
                .saturating_sub(judged.forwarder_count()),
        };
        if count > config.max_methods {
            let message = format!(
                "`{}` has {count} methods (limit: {}), split its responsibilities into focused {parts}",
                name, config.max_methods
            );
            emit_violation(
                violations,
                fp,
                span,
                ViolationType::HighMethodCount {
                    type_name: judged.into_name(),
                },
                message,
            );
        }
    }
}

#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks"
))]
mod shapes {
    #[cfg(any(
        feature = "go-checks",
        feature = "kotlin-checks",
        feature = "python-checks"
    ))]
    use super::TypeExtent;
    use super::{FunctionExtent, Subject};
    use crate::ir::Callable;
    #[cfg(any(
        feature = "go-checks",
        feature = "kotlin-checks",
        feature = "python-checks"
    ))]
    use crate::ir::MethodOwner;

    impl FunctionExtent for Callable {
        fn subject(&self) -> Subject<'_> {
            Subject {
                name: &self.name,
                span: self.span,
            }
        }

        fn param_count(&self) -> usize {
            self.param_count
        }

        fn body_line_count(&self) -> usize {
            self.body_line_count
        }
    }

    #[cfg(any(
        feature = "go-checks",
        feature = "kotlin-checks",
        feature = "python-checks"
    ))]
    impl TypeExtent for MethodOwner {
        fn subject(&self) -> Subject<'_> {
            Subject {
                name: &self.name,
                span: self.span,
            }
        }

        fn method_count(&self) -> usize {
            self.method_count
        }

        fn forwarder_count(&self) -> usize {
            self.forwarder_count
        }

        fn into_name(self) -> Box<str> {
            self.name
        }
    }
}
