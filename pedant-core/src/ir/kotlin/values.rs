//! Where a value in a `catch` clause goes: to a name, or out of the code around
//! that name.

use std::collections::BTreeSet;
use std::iter::successors;

use pedant_syntax::tree_sitter::Node;

use super::catches::Catches;
use super::context::Context;
use super::described::{attached_to, describes, receivers};
use super::syntax::{child_of_kind, text_of_kind};

/// How far out a name or a label is looked up, in clauses or in lambdas. Code
/// that people write stays far below it, and it keeps each lookup cheap.
pub(super) const LEVELS_SEARCHED: usize = 64;

/// Names that get a value.
struct Target<'s> {
    names: Box<[&'s str]>,
    /// The clauses whose exception has reached the names.
    reached: BTreeSet<usize>,
    /// The innermost lambda around the target.
    lambda: Option<usize>,
    /// The target whose value the code around this one makes.
    outer: Option<usize>,
}

/// One lambda, and what a `return@` in it calls it.
struct Lambda<'s> {
    label: Option<&'s str>,
    outer: Option<usize>,
}

/// Every target and lambda met so far in a clause, in source order.
#[derive(Default)]
pub(super) struct Values<'s> {
    targets: Vec<Target<'s>>,
    lambdas: Vec<Lambda<'s>>,
}

impl<'s> Values<'s> {
    /// Write into `context`, which is that of `node` in `holder`, where a value
    /// inside `node` goes. `called` is the name of the call that `node` is an
    /// argument of.
    pub(super) fn follow(
        &mut self,
        node: Node<'_>,
        holder: Node<'_>,
        called: Option<&'s str>,
        context: &mut Context<'s>,
        source: &'s [u8],
    ) {
        if context.handler.is_none() {
            return;
        }
        match node.kind() {
            "lambda_literal" => {
                let stated = text_of_kind(holder, "label", source);
                let label = stated.map(|label| label.trim_end_matches('@')).or(called);
                context.lambda = Some(self.enter(label, context.lambda));
            }
            "jump_expression" => self.leave(node, context, source),
            _ => {}
        }
        if describes(node, holder, source) {
            context.thrown = None;
            context.receiver = None;
            context.attached = None;
        }
        let received = receivers(node, source);
        context.receiver = self.target(received, context.lambda, context.receiver);
        let attached = attached_to(node, source).into_iter().collect();
        context.attached = self.target(attached, context.lambda, context.attached);
    }

    fn enter(&mut self, label: Option<&'s str>, outer: Option<usize>) -> usize {
        self.lambdas.push(Lambda { label, outer });
        self.lambdas.len() - 1
    }

    /// A value leaves by the jump `node`. A `return@` gives it to the lambda it
    /// names, and so to what that lambda is in. Any other jump, and a `return@`
    /// to code outside the clause, gives it to nothing here.
    fn leave(&self, node: Node<'_>, context: &mut Context<'s>, source: &[u8]) {
        let left = child_of_kind(node, "return@")
            .and_then(|_| text_of_kind(node, "label", source))
            .and_then(|label| self.labelled(context.lambda, label));
        context.thrown = context.thrown.filter(|thrown| left > thrown.lambda);
        context.receiver = self.around(left, context.receiver);
        context.attached = self.around(left, context.attached);
    }

    /// The innermost lambda called `label`, from `lambda` outward.
    fn labelled(&self, lambda: Option<usize>, label: &str) -> Option<usize> {
        successors(lambda, |number| self.lambdas.get(*number)?.outer)
            .take(LEVELS_SEARCHED)
            .find(|number| {
                let entered = self.lambdas.get(*number);
                entered.is_some_and(|entered| entered.label == Some(label))
            })
    }

    /// The innermost target that holds the lambda `left`, from `target` outward.
    fn around(&self, left: Option<usize>, target: Option<usize>) -> Option<usize> {
        successors(target, |number| self.targets.get(*number)?.outer)
            .take(LEVELS_SEARCHED)
            .find(|number| {
                let target = self.targets.get(*number);
                target.is_some_and(|target| left > target.lambda)
            })
    }

    /// The number of a new target that holds `names`. Without a name there is
    /// none, and a value goes on to `outer`.
    fn target(
        &mut self,
        names: Box<[&'s str]>,
        lambda: Option<usize>,
        outer: Option<usize>,
    ) -> Option<usize> {
        if names.is_empty() {
            return outer;
        }
        self.targets.push(Target {
            names,
            reached: BTreeSet::new(),
            lambda,
            outer,
        });
        Some(self.targets.len() - 1)
    }

    /// A value called `name`, in the clause that `context` states, reaches its
    /// targets. Their names carry from here on each exception that it carries.
    pub(super) fn reach(&mut self, name: &str, context: &Context<'s>, catches: &mut Catches<'s>) {
        for target in [context.receiver, context.attached].into_iter().flatten() {
            let carried: Box<[usize]> = catches.carried(context.handler, name).collect();
            self.give(target, &carried, catches);
        }
    }

    /// The names of target number `target` carry what each clause in `carried`
    /// caught.
    fn give(&mut self, target: usize, carried: &[usize], catches: &mut Catches<'s>) {
        let Some(target) = self.targets.get_mut(target) else {
            return;
        };
        for clause in carried {
            if target.reached.insert(*clause) {
                catches.carry(*clause, &target.names);
            }
        }
    }
}
