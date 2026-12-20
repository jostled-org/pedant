//! The single places the Bash checks judge.

use std::collections::BTreeSet;

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::{children, code_children, span_of};

use super::commands::{arguments, condition, first_line, last_statement, name, sets_errexit};
use super::facts::{BashSite, BashSiteKind};

/// The commands whose failure status can come when nothing went wrong.
const STATUS_IS_NO_FAILURE: &[&str] = &["kill", "let", "wait"];

/// The options of `cd` and `pushd` that name no place.
const DIRECTORY_OPTIONS: &[&str] = &["-L", "-P", "-e", "-@", "-n", "--"];

/// A condition open around the node under visit: the depth of its construct,
/// and its bytes.
struct Condition {
    depth: usize,
    start: usize,
    end: usize,
}

/// The sites of one file, found as the walk meets them.
pub(super) struct Sites<'s> {
    source: &'s [u8],
    conditions: Vec<Condition>,
    /// The first byte of each statement whose status a `||` or an `&&` tests.
    tested: BTreeSet<usize>,
    /// Each list that a redirect wraps whole, by its node id. The grammar puts
    /// the redirect of `a || : > file` around the list, not on the `:`.
    redirected: BTreeSet<usize>,
    sets_errexit: bool,
    found: Vec<BashSite>,
}

impl<'s> Sites<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            conditions: Vec::new(),
            tested: BTreeSet::new(),
            redirected: BTreeSet::new(),
            sets_errexit: false,
            found: Vec::new(),
        }
    }

    /// Take in `node`, at `depth`.
    pub(super) fn visit(&mut self, node: Node<'_>, depth: usize) {
        while self
            .conditions
            .last()
            .is_some_and(|open| open.depth >= depth)
        {
            self.conditions.pop();
        }
        let opened = match node.kind() {
            "if_statement" => condition(node, "if", "then"),
            "elif_clause" => condition(node, "elif", "then"),
            "while_statement" => children(node)
                .next()
                .and_then(|keyword| condition(node, keyword.kind(), "body")),
            "list" => {
                self.list(node);
                None
            }
            "redirected_statement" => {
                let body = node.child_by_field_name("body");
                let list = body.filter(|body| body.kind() == "list");
                self.redirected.extend(list.map(|list| list.id()));
                None
            }
            "command" => {
                self.command(node);
                None
            }
            _ => None,
        };
        if let Some((start, end)) = opened {
            self.conditions.push(Condition { depth, start, end });
        }
    }

    fn list(&mut self, list: Node<'_>) {
        let (Some(left), Some(right)) = (code_children(list).next(), code_children(list).last())
        else {
            return;
        };
        let Some(operator) = children(list).find(|child| matches!(child.kind(), "||" | "&&"))
        else {
            return;
        };
        let last = last_statement(left);
        self.tested.insert(last.start_byte());
        if operator.kind() == "||"
            && self.is_bare_success(list, right)
            && !self.fails_when_fine(last)
        {
            self.found.push(BashSite {
                kind: BashSiteKind::HiddenFailure,
                span: span_of(list),
                detail: Box::from(self.spelling(last)),
            });
        }
    }

    /// The name of a command, or the first line of any other statement.
    fn spelling(&self, statement: Node<'_>) -> &'s str {
        let called = (statement.kind() == "command")
            .then(|| name(statement, self.source))
            .flatten();
        called.unwrap_or_else(|| first_line(statement, self.source))
    }

    /// Whether `node`, the right of `list`, is `true` or `:` alone, which
    /// only succeeds. A `:` whose list a redirect wraps writes a file.
    fn is_bare_success(&self, list: Node<'_>, node: Node<'_>) -> bool {
        let called = (node.kind() == "command" && code_children(node).count() == 1)
            .then(|| name(node, self.source))
            .flatten();
        match called {
            Some("true") => true,
            Some(":") => !self.redirected.contains(&list.id()),
            _ => false,
        }
    }

    /// Whether `statement` gives a failure status when nothing went wrong.
    fn fails_when_fine(&self, statement: Node<'_>) -> bool {
        let is_arithmetic = statement.kind() == "compound_statement"
            && children(statement)
                .next()
                .is_some_and(|opening| opening.kind() == "((");
        let called = (statement.kind() == "command")
            .then(|| name(statement, self.source))
            .flatten();
        match called {
            Some("read") => reads_to_end(&arguments(statement, self.source)),
            Some(called) => STATUS_IS_NO_FAILURE.contains(&called),
            None => is_arithmetic,
        }
    }

    fn command(&mut self, command: Node<'_>) {
        self.sets_errexit |= sets_errexit(command, self.source);
        if !matches!(name(command, self.source), Some("cd" | "pushd")) {
            return;
        }
        let given = arguments(command, self.source);
        let target = given
            .iter()
            .find(|argument| !DIRECTORY_OPTIONS.contains(argument));
        let named = target.is_some_and(|target| !target.chars().all(|c| matches!(c, '.' | '/')));
        if named && !self.is_tested(command) {
            self.found.push(BashSite {
                kind: BashSiteKind::UntestedCd,
                span: span_of(command),
                detail: Box::from(first_line(command, self.source)),
            });
        }
    }

    /// Whether a `||`, an `&&`, or a condition tests `command`'s status.
    fn is_tested(&self, command: Node<'_>) -> bool {
        let at = command.start_byte();
        self.tested.contains(&at)
            || self
                .conditions
                .iter()
                .any(|open| (open.start..open.end).contains(&at))
    }

    /// Every site, in source order, and whether the file turns on `errexit`.
    pub(super) fn into_facts(mut self) -> (Box<[BashSite]>, bool) {
        self.found
            .sort_by_key(|site| (site.span.line, site.span.column));
        (self.found.into_boxed_slice(), self.sets_errexit)
    }
}

/// Whether `read`'s arguments make it read to the end of its input, where it
/// fails: `-d ''`.
fn reads_to_end(given: &[&str]) -> bool {
    given.windows(2).any(|pair| {
        let delimits =
            pair[0].starts_with('-') && !pair[0].starts_with("--") && pair[0].ends_with('d');
        delimits && matches!(pair[1], "''" | "\"\"")
    })
}
