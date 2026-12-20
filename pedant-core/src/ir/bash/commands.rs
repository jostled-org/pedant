//! Small questions about Bash commands.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::contents::Part;
use crate::ir::tree::{children, code_children};

/// The part of a body that `node` is, for a fingerprint.
pub(super) fn part<'s>(node: Node<'_>, source: &'s [u8]) -> Option<Part<'s>> {
    match node.kind() {
        "command" => name(node, source).map(Part::Call),
        "variable_assignment" => Some(Part::Binding),
        _ => None,
    }
}

/// The name a command runs, as the source spells it.
pub(super) fn name<'s>(command: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    let named = command.child_by_field_name("name")?;
    Some(node_text(named, source))
}

/// The arguments of a command, as the source spells them.
pub(super) fn arguments<'s>(command: Node<'_>, source: &'s [u8]) -> Vec<&'s str> {
    let mut cursor = command.walk();
    command
        .children_by_field_name("argument", &mut cursor)
        .map(|argument| node_text(argument, source))
        .collect()
}

/// The statement that gives the status of `node`: the last command of a list
/// or a pipeline, what a `!` negates, and what a redirect wraps.
pub(super) fn last_statement(node: Node<'_>) -> Node<'_> {
    let mut statement = node;
    loop {
        let inner = match statement.kind() {
            "list" | "pipeline" | "negated_command" => code_children(statement).last(),
            "redirected_statement" => statement.child_by_field_name("body"),
            _ => None,
        };
        match inner {
            Some(inner) => statement = inner,
            None => return statement,
        }
    }
}

/// The first line of `node`'s text.
pub(super) fn first_line<'s>(node: Node<'_>, source: &'s [u8]) -> &'s str {
    let text = node_text(node, source);
    text.lines().next().unwrap_or(text)
}

/// The byte range from the end of `node`'s keyword `opening` to the start of
/// its keyword `closing`, or to the start of its field `closing` when it has
/// no such keyword: where its condition stands.
pub(super) fn condition(node: Node<'_>, opening: &str, closing: &str) -> Option<(usize, usize)> {
    let mut start = None;
    for child in children(node) {
        let kind = child.kind();
        if kind == opening && start.is_none() {
            start = Some(child.end_byte());
        }
        if kind == closing {
            return Some((start?, child.start_byte()));
        }
    }
    let end = node.child_by_field_name(closing)?.start_byte();
    Some((start?, end))
}

/// Whether a command is `set` and turns on `errexit`.
pub(super) fn sets_errexit(command: Node<'_>, source: &[u8]) -> bool {
    if name(command, source) != Some("set") {
        return false;
    }
    options_set_errexit(&arguments(command, source))
}

/// Whether a line of text the grammar could not read holds a `set` command that
/// turns `errexit` on, read word by word between command separators.
pub(super) fn line_sets_errexit(line: &str) -> bool {
    line.split([';', '&', '|']).any(|segment| {
        let mut words = segment.split_whitespace();
        words.next() == Some("set") && options_set_errexit(&words.collect::<Vec<_>>())
    })
}

/// Whether `node` is a command named by a word that closes a construct, which
/// Bash refuses where a command belongs and the grammar reads as a command.
pub(super) fn is_closing_word(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "command"
        && matches!(
            name(node, source),
            Some("}" | "do" | "done" | "elif" | "else" | "esac" | "fi" | "then")
        )
}

/// Whether the words a `set` command is given turn `errexit` on. A word after
/// `--` is a positional parameter, not an option.
pub(super) fn options_set_errexit(given: &[&str]) -> bool {
    let options = given
        .iter()
        .position(|word| *word == "--")
        .map_or(given, |end| &given[..end]);
    let short = options.iter().any(|option| is_short_e(option));
    let long = options.windows(2).any(|pair| pair == ["-o", "errexit"]);
    short || long
}

/// Whether a `#!` line hands its interpreter `-e`.
pub(super) fn shebang_sets_errexit(line: &str) -> bool {
    line.strip_prefix("#!")
        .is_some_and(|rest| rest.split_whitespace().skip(1).any(is_short_e))
}

/// Whether `flag` is a cluster of short options that holds `e`, as `-e` or
/// `-euo` is.
fn is_short_e(flag: &str) -> bool {
    flag.strip_prefix('-').is_some_and(|options| {
        !options.starts_with('-')
            && options.contains('e')
            && options.chars().all(|option| option.is_ascii_alphabetic())
    })
}

/// The numbered parameter an expansion names, from 1 up. Without braces Bash
/// reads one digit, so `$10` names the first parameter.
pub(super) fn positional(expansion: Node<'_>, source: &[u8]) -> Option<usize> {
    let named = code_children(expansion).find(|child| child.kind() == "variable_name")?;
    let text = node_text(named, source);
    let digits = match expansion.kind() {
        "simple_expansion" => text.get(..1)?,
        _ => text,
    };
    digits.parse::<usize>().ok().filter(|number| *number > 0)
}
