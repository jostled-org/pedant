//! The single sites the Kotlin checks judge, met on the one walk.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::tree::children;

use super::catches::{self, Catches};
use super::context::{Called, Context, Thrown, provides};
use super::declarations;
use super::extensions::TopLevel;
use super::facts::{CaughtType, KotlinSite, KotlinSiteKind};
use super::found::Found;
use super::syntax::{
    call_name, child_of_kind, code_children, is_label, member_parts, takes_function,
    unparenthesized,
};
use super::values::Values;

/// The standard library's scope functions.
const SCOPE_FUNCTIONS: &[&str] = &["let", "run", "with", "apply", "also"];

/// Calls that make a coroutine scope.
const SCOPE_FACTORIES: &[&str] = &["CoroutineScope", "MainScope"];

const DISPATCHERS: &[&str] = &["IO", "Default", "Main", "Unconfined"];

/// One open node.
#[derive(Default)]
struct Level<'s> {
    context: Context<'s>,
    /// Whether the last property directly in this node is a provider.
    property_provides: bool,
    /// Whether a clause of this `try` has caught cancellation.
    caught_cancellation: bool,
}

/// The sites met so far, and what surrounds the node under visit.
pub(super) struct Sites<'s> {
    source: &'s [u8],
    /// Every node that holds the one under visit, the file first.
    open: Vec<Level<'s>>,
    found: Found,
    catches: Catches<'s>,
    values: Values<'s>,
    top_level: TopLevel,
}

impl<'s> Sites<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            open: vec![Level {
                context: Context {
                    outside_functions: true,
                    ..Context::default()
                },
                ..Level::default()
            }],
            found: Found::default(),
            catches: Catches::default(),
            values: Values::default(),
            top_level: TopLevel::Empty,
        }
    }

    /// Read the node under visit, at `depth` in `holder`.
    pub(super) fn visit(&mut self, node: Node<'_>, depth: usize, holder: Option<Node<'_>>) {
        let Some(holder) = holder else {
            return;
        };
        if depth == 1 {
            self.top_level.visit(node, self.source);
        }
        self.open.truncate(depth);
        let around = self.open.last().map(|level| level.context);
        let mut context = around.unwrap_or_default().within(node, holder, self.source);
        let called = around.and_then(|around| around.called);
        let called = called.map(|called| called.name);
        self.values
            .follow(node, holder, called, &mut context, self.source);
        match node.kind() {
            "postfix_expression" | "directly_assignable_expression" => self.read_assertions(node),
            "property_declaration" => {
                self.enter_property(node);
                self.read_declaration(node, holder, &context);
            }
            "getter" | "setter" => context.replaceable |= self.follows_provider(),
            "catch_block" => self.enter_clause(node, &mut context),
            "jump_expression" if child_of_kind(node, "throw").is_some() => {
                self.enter_throw(node, &mut context);
            }
            "call_expression" => self.enter_call(node, &mut context),
            "navigation_expression" => self.read_member(node, holder, &context),
            "simple_identifier" => self.read_name(node, holder, &context),
            _ => self.read_declaration(node, holder, &context),
        }
        self.open.push(Level {
            context,
            ..Level::default()
        });
    }

    /// Every `!!` directly in `node`. The grammar states an assignment's target
    /// flat, so one target can hold several.
    fn read_assertions(&mut self, node: Node<'_>) {
        for _ in children(node).filter(|child| child.kind() == "!!") {
            self.found
                .state(node, KotlinSiteKind::NotNullAssertion, "!!");
        }
    }

    /// Keep whether the property `node` is a provider. The grammar states an
    /// accessor on a line of its own beside its property.
    fn enter_property(&mut self, node: Node<'_>) {
        let provides = provides(node, self.source);
        if let Some(holder) = self.open.last_mut() {
            holder.property_provides = provides;
        }
    }

    /// Whether the last property beside the node under visit is a provider.
    fn follows_provider(&self) -> bool {
        self.open
            .last()
            .is_some_and(|holder| holder.property_provides)
    }

    fn enter_clause(&mut self, node: Node<'_>, context: &mut Context<'s>) {
        let after_cancellation = self
            .open
            .last()
            .is_some_and(|attempt| attempt.caught_cancellation);
        let Some((clause, named)) =
            catches::clause(node, context.suspended, after_cancellation, self.source)
        else {
            return;
        };
        if let Some(attempt) = self.open.last_mut() {
            attempt.caught_cancellation |= clause.caught == CaughtType::Cancellation;
        }
        let site = self
            .found
            .state(node, KotlinSiteKind::CatchClause(clause), named);
        let outer = context.handler;
        context.handler = Some(self.catches.open(node, site, outer, self.source));
    }

    /// A `throw`. One that throws a call inside a clause drops the cause,
    /// unless a name inside it proves otherwise.
    fn enter_throw(&mut self, node: Node<'_>, context: &mut Context<'s>) {
        self.catches.throws(context.handler);
        let thrown = code_children(node).last().map(unparenthesized);
        let name = thrown.and_then(|thrown| made_by(thrown, self.source));
        context.thrown = context.handler.zip(name).map(|(clause, name)| Thrown {
            clause,
            site: self
                .found
                .state(node, KotlinSiteKind::ThrowWithoutCause, name),
            lambda: context.lambda,
        });
    }

    fn enter_call(&mut self, node: Node<'_>, context: &mut Context<'s>) {
        let Some(name) = call_name(node, self.source) else {
            return;
        };
        match name {
            "runCatching" if context.suspended => {
                self.found
                    .state(node, KotlinSiteKind::SuspendedRunCatching, name);
            }
            "runBlocking" if !context.in_main => {
                let call = KotlinSiteKind::RunBlockingCall {
                    outside_functions: context.outside_functions,
                };
                self.found.state(node, call, name);
            }
            "ensureActive" => self.catches.ensures_active(context.handler),
            _ => {}
        }
        let scope = (SCOPE_FUNCTIONS.contains(&name) && takes_function(node))
            .then(|| self.enter_scope_function(node, name, context.scope));
        context.called = Some(Called { name, scope });
    }

    /// A scope function. It is a site once another is met in its lambda, and
    /// `outermost` is the site of the one whose lambda this one is in.
    fn enter_scope_function(
        &mut self,
        node: Node<'_>,
        name: &str,
        outermost: Option<usize>,
    ) -> usize {
        match outermost {
            Some(outermost) => {
                self.found.settle(outermost, true);
                outermost
            }
            None => {
                let site = self
                    .found
                    .state(node, KotlinSiteKind::NestedScopeFunctions, name);
                self.found.settle(site, false);
                site
            }
        }
    }

    /// A member of something: of a scope nothing owns, or of `Dispatchers`.
    fn read_member(&mut self, node: Node<'_>, holder: Node<'_>, context: &Context<'s>) {
        let Some((receiver, member)) = member_parts(node, self.source) else {
            return;
        };
        let called = (holder.kind() == "call_expression").then_some(member);
        if let Some(scope) = unowned_scope(receiver, called, self.source) {
            self.found.state(node, KotlinSiteKind::UnownedScope, scope);
        }
        let is_dispatcher = DISPATCHERS.contains(&member)
            && last_name(receiver, self.source) == Some("Dispatchers");
        if is_dispatcher && !context.replaceable {
            let spelling = format!("Dispatchers.{member}");
            self.found
                .state(node, KotlinSiteKind::DispatcherReference, &spelling);
        }
    }

    /// A name that stands for a value, and not for a member, an argument, or a
    /// variable it declares.
    fn read_name(&mut self, node: Node<'_>, holder: Node<'_>, context: &Context<'s>) {
        let names_a_part = matches!(holder.kind(), "navigation_suffix" | "variable_declaration");
        if !names_a_part && !is_label(node, holder) {
            self.pass_cause(node, context);
        }
    }

    /// `name` is a value. When it carries the caught exception, the `throw` it
    /// is in passes that on, and so does each name it is given to.
    fn pass_cause(&mut self, name: Node<'_>, context: &Context<'s>) {
        let name = node_text(name, self.source);
        let passed = context.thrown.filter(|thrown| {
            let mut carried = self.catches.carried(context.handler, name);
            carried.any(|clause| clause == thrown.clause)
        });
        if let Some(thrown) = passed {
            self.found.settle(thrown.site, false);
        }
        self.values.reach(name, context, &mut self.catches);
    }

    fn read_declaration(&mut self, node: Node<'_>, holder: Node<'_>, context: &Context<'s>) {
        let Some((name, kinds)) = declarations::sites(node, holder, context, self.source) else {
            return;
        };
        for kind in kinds {
            self.found.state(node, kind, name);
        }
    }

    /// Every site that stands, in source order.
    pub(super) fn into_facts(mut self) -> Box<[KotlinSite]> {
        self.catches.settle(&mut self.found);
        self.top_level
            .into_site()
            .into_iter()
            .chain(self.found.standing())
            .collect()
    }
}

/// Calls that give back what they are called on.
const SAME_VALUE: &[&str] = &["initCause", "apply", "also"];

/// The name of the call that makes a thrown value: `X` in `X(…)` and in
/// `X(…).initCause(…)`, and `b` in `X(…).b()`. A value that already has a name
/// is made by none.
fn made_by<'s>(thrown: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    let mut call = thrown;
    while call.kind() == "call_expression" {
        let called_on = code_children(call)
            .next()
            .and_then(|callee| member_parts(callee, source))
            .filter(|(_, member)| SAME_VALUE.contains(member));
        match called_on {
            Some((receiver, _)) => call = unparenthesized(receiver),
            None => return call_name(call, source),
        }
    }
    None
}

/// The scope `receiver` is, when nothing owns it: `GlobalScope`, or one made
/// where `called` is called on it. One that is stored has an owner that can
/// cancel it, and `apply` and `also` give back the scope to store.
fn unowned_scope<'s>(
    receiver: Node<'_>,
    called: Option<&str>,
    source: &'s [u8],
) -> Option<&'s str> {
    match receiver.kind() {
        "call_expression" => call_name(receiver, source).filter(|name| {
            SCOPE_FACTORIES.contains(name)
                && called.is_some_and(|called| !matches!(called, "apply" | "also"))
        }),
        _ => last_name(receiver, source).filter(|name| *name == "GlobalScope"),
    }
}

/// The last part of a dotted name.
fn last_name<'s>(node: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    match node.kind() {
        "simple_identifier" => Some(node_text(node, source)),
        _ => member_parts(node, source).map(|(_, member)| member),
    }
}
