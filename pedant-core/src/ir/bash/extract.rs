//! The one walk that states a Bash source's facts.

use pedant_syntax::SyntaxLanguage;
use pedant_syntax::tree_sitter::{Node, parse_bound, walk_levels};

use crate::ir::around::Around;
use crate::ir::{CallableContents, LineRange};

use super::commands::{is_closing_word, line_sets_errexit, part, positional, shebang_sets_errexit};
use super::facts::BashFacts;
use super::functions::Functions;
use super::nesting;
use super::sites::Sites;

/// Parse `source` as Bash and state its facts.
///
/// Bash is never refused. A top-level statement that holds code the parser
/// guessed at gives no fact, and its lines go in
/// [`unread`](BashFacts::unread). A source the parser gives no tree for, or
/// whose root is itself an error because no program was accepted, is unread
/// whole.
pub fn extract_bash(source: &str) -> BashFacts {
    let line_count = source.lines().count();
    let shebang = source.lines().next().is_some_and(shebang_sets_errexit);
    let parsed = parse_bound(source, SyntaxLanguage::Bash);
    let Some(root) = parsed
        .as_ref()
        .map(|parsed| parsed.root())
        .filter(|root| !root.is_error())
    else {
        let whole = LineRange {
            first: 1,
            last: line_count,
        };
        let unread: Box<[LineRange]> = (line_count > 0).then_some(whole).into_iter().collect();
        return BashFacts {
            line_count,
            control_flow: Box::new([]),
            callables: Box::new([]),
            contents: CallableContents::default(),
            sites: Box::new([]),
            sets_errexit: shebang || unread_sets_errexit(source, &unread),
            unread,
        };
    };
    let bytes = source.as_bytes();
    let mut control_flow = Vec::new();
    let mut functions = Functions::new(bytes);
    let mut contents = CallableContents::default();
    let mut sites = Sites::new(bytes);
    let mut unread = Unread::default();
    let mut around = Around::new(root, nesting::construct);
    walk_levels(root, |node, depth| {
        if unread.skips(node, depth, bytes) {
            return;
        }
        let callable = functions.visit(node);
        around.enter(node, depth, callable);
        control_flow.extend(around.control_flow());
        contents.add(around.callable(), part(node, bytes));
        if matches!(node.kind(), "simple_expansion" | "expansion")
            && let Some(number) = positional(node, bytes)
        {
            functions.reads(around.callable(), number);
        }
        sites.visit(node, depth);
    });
    let (sites, sets_errexit) = sites.into_facts();
    let unread = unread.runs.into_boxed_slice();
    BashFacts {
        line_count,
        control_flow: control_flow.into_boxed_slice(),
        callables: functions.into_facts(),
        contents,
        sites,
        sets_errexit: sets_errexit || shebang || unread_sets_errexit(source, &unread),
        unread,
    }
}

/// Whether a line in an unread run sets `errexit`. Nothing read that run, so
/// its text is read word by word: a `cd` after it must not be judged as if the
/// script went on past a failure.
fn unread_sets_errexit(source: &str, unread: &[LineRange]) -> bool {
    if unread.is_empty() {
        return false;
    }
    let lines: Vec<&str> = source.lines().collect();
    unread
        .iter()
        .filter_map(|run| lines.get(run.first.saturating_sub(1)..run.last))
        .flatten()
        .any(|line| line_sets_errexit(line))
}

/// Whether a top-level statement holds code the parser guessed at: an error or
/// missing node, or a closing word read as a command.
fn guessed(statement: Node<'_>, source: &[u8]) -> bool {
    if statement.has_error() || statement.is_error() || statement.is_missing() {
        return true;
    }
    let mut closing = is_closing_word(statement, source);
    walk_levels(statement, |node, _| {
        closing = closing || is_closing_word(node, source);
    });
    closing
}

/// The top-level statements the grammar could not read whole.
#[derive(Default)]
struct Unread {
    /// Each run of them, in source order.
    runs: Vec<LineRange>,
    /// Whether the top-level statement under visit is one.
    open: bool,
}

impl Unread {
    /// Whether `node`, at `depth`, is in an unread statement. Consecutive
    /// unread statements form one run.
    fn skips(&mut self, node: Node<'_>, depth: usize, source: &[u8]) -> bool {
        if depth != 1 {
            return self.open;
        }
        let was_open = self.open;
        self.open = guessed(node, source);
        if !self.open {
            return false;
        }
        let first = node.start_position().row + 1;
        let last = node.end_position().row + 1;
        match self.runs.last_mut().filter(|_| was_open) {
            Some(run) => run.last = last,
            None => self.runs.push(LineRange { first, last }),
        }
        true
    }
}
