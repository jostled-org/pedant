//! What the shared size checks read of a script's functions and classes.

use crate::ir::script::{ScriptClass, ScriptFunction};
use crate::style::extent::{FunctionExtent, Subject, TypeExtent};

/// What a script groups its parameters into.
pub(super) const PARAMETER_ADVICE: &str = "group them into an options object";

impl FunctionExtent for ScriptFunction {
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

impl TypeExtent for ScriptClass {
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
