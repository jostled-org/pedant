//! What the code around a node means for it, carried down the walk.

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::code_children;

use super::declarations::segments;
use super::syntax::{child_of_kind, has_modifier, text_of_kind};

/// Calls that run the lambda they are given as a coroutine, and `suspend`,
/// which makes a lambda a suspend function.
const COROUTINE_BUILDERS: &[&str] = &[
    "launch",
    "async",
    "runBlocking",
    "withContext",
    "coroutineScope",
    "supervisorScope",
    "withTimeout",
    "withTimeoutOrNull",
    "flow",
    "channelFlow",
    "callbackFlow",
    "produce",
    "runTest",
    "repeatOnLifecycle",
    "suspend",
];

/// The call whose arguments hold the node under visit, directly.
#[derive(Debug, Clone, Copy)]
pub(super) struct Called<'s> {
    pub(super) name: &'s str,
    /// The site of the outermost scope function that the call is or is in.
    pub(super) scope: Option<usize>,
}

/// A `throw` of a call, in the `catch` clause whose cause it has to pass on.
#[derive(Debug, Clone, Copy)]
pub(super) struct Thrown {
    pub(super) clause: usize,
    pub(super) site: usize,
    /// The innermost lambda around it, in the same clause.
    pub(super) lambda: Option<usize>,
}

/// What surrounds one node.
///
/// A *function* here is a named or anonymous function, an accessor, or a
/// member of a class or an object literal. A class is one too, because its
/// constructor runs when a caller calls it. A lambda is none: its code reads as
/// part of the code around it.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Context<'s> {
    /// The code runs in a coroutine or a suspend function.
    pub(super) suspended: bool,
    /// The code runs with the file, in no function.
    pub(super) outside_functions: bool,
    /// The code is in a top-level `main`.
    pub(super) in_main: bool,
    /// Nothing declared here is visible outside the file.
    pub(super) hidden: bool,
    /// The value is one a caller or an injector can replace: a parameter's
    /// default, or part of a declaration annotated `@Provides`.
    pub(super) replaceable: bool,
    /// A constructor parameter here is a property of a data class.
    pub(super) in_data_class: bool,
    /// The `catch` clause around the code, in the same function.
    pub(super) handler: Option<usize>,
    /// The `throw` of a call around the code, in the same function, that a value
    /// here reaches.
    pub(super) thrown: Option<Thrown>,
    /// The innermost lambda around the code, in the same clause, as `Values`
    /// numbers them.
    pub(super) lambda: Option<usize>,
    /// The names that a value here is given to, as `Values` numbers them.
    pub(super) receiver: Option<usize>,
    /// The exception that a value here is attached to, numbered as they are.
    pub(super) attached: Option<usize>,
    /// The outermost scope function whose lambda holds the code, in the same
    /// function.
    pub(super) scope: Option<usize>,
    pub(super) called: Option<Called<'s>>,
}

impl<'s> Context<'s> {
    /// The context of `node` in `holder`, whose context is `self`.
    pub(super) fn within(self, node: Node<'_>, holder: Node<'_>, source: &[u8]) -> Self {
        let mut context = Self {
            called: self.called.filter(|_| carries_arguments(node)),
            ..self
        };
        match node.kind() {
            "function_declaration"
            | "anonymous_function"
            | "getter"
            | "setter"
            | "class_declaration"
            | "object_declaration"
            | "class_body"
            | "enum_class_body" => {
                context.enter_function();
                context.in_main = is_main(node, holder, source);
            }
            "function_body" => context.suspended = is_suspend(holder),
            "lambda_literal" => context.enter_lambda(self.called),
            "function_value_parameters" | "class_parameter" => context.replaceable = true,
            "primary_constructor" => context.in_data_class = has_modifier(holder, "data"),
            _ => {}
        }
        context.hidden |= hides(node);
        context.replaceable |= provides(node, source);
        context
    }

    /// Forget what another function's code stands in.
    fn enter_function(&mut self) {
        *self = Self {
            hidden: self.hidden,
            replaceable: self.replaceable,
            ..Self::default()
        };
    }

    fn enter_lambda(&mut self, called: Option<Called<'s>>) {
        let Some(called) = called else {
            return;
        };
        self.suspended |= COROUTINE_BUILDERS.contains(&called.name);
        self.scope = called.scope.or(self.scope);
    }
}

/// Whether `node` stands between a call and a lambda that the call is given.
fn carries_arguments(node: Node<'_>) -> bool {
    match node.kind() {
        "call_suffix" | "value_arguments" | "value_argument" | "annotated_lambda" => true,
        "prefix_expression" => child_of_kind(node, "label").is_some(),
        _ => false,
    }
}

fn is_main(node: Node<'_>, holder: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "function_declaration"
        && holder.kind() == "source_file"
        && text_of_kind(node, "simple_identifier", source) == Some("main")
}

/// A named function states `suspend` as a modifier, an anonymous one as its
/// own keyword.
fn is_suspend(function: Node<'_>) -> bool {
    has_modifier(function, "suspend") || child_of_kind(function, "suspend").is_some()
}

/// Whether a declaration in `node` is out of sight of other files: it is local
/// to a block, or a member of a private or an anonymous type. An enum entry's
/// own members are anonymous too.
fn hides(node: Node<'_>) -> bool {
    match node.kind() {
        "statements" | "object_literal" | "enum_entry" => true,
        "class_declaration" | "object_declaration" | "companion_object" => {
            has_modifier(node, "private")
        }
        _ => false,
    }
}

/// Whether a declaration is annotated `@Provides`.
pub(super) fn provides(node: Node<'_>, source: &[u8]) -> bool {
    matches!(
        node.kind(),
        "function_declaration" | "property_declaration" | "getter"
    ) && annotations(node)
        .flat_map(code_children)
        .filter_map(annotation_type)
        .any(|named| segments(named, source).last() == Some("Provides"))
}

/// The type one part of an annotation names, with arguments after it or not.
/// `@[A B]` is one annotation with two such parts.
fn annotation_type(part: Node<'_>) -> Option<Node<'_>> {
    match part.kind() {
        "user_type" => Some(part),
        "constructor_invocation" => child_of_kind(part, "user_type"),
        _ => None,
    }
}

/// The annotations of a declaration.
pub(super) fn annotations<'tree>(declaration: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    child_of_kind(declaration, "modifiers")
        .into_iter()
        .flat_map(code_children)
        .filter(|modifier| modifier.kind() == "annotation")
}
