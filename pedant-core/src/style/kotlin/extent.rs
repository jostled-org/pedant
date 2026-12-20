//! What the shared size checks read of a Kotlin file's callables and types.

use crate::ir::kotlin::{KotlinCallable, KotlinType};
use crate::style::extent::{FunctionExtent, Subject, TypeExtent};

/// What Kotlin groups its parameters into.
pub(super) const PARAMETER_ADVICE: &str = "group them into a data class";

impl FunctionExtent for KotlinCallable {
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

impl TypeExtent for KotlinType {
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
