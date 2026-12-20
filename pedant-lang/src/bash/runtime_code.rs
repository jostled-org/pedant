//! Shells that run code built at runtime: what a pipe feeds them, what a
//! process writes for them, and a command string that holds an expansion.
//!
//! `eval` is a row of the command table. These forms are decided by a
//! command's words, so both tiers read them with [`runtime_code`].

use std::sync::Arc;

use pedant_types::{
    Capability, CapabilityFinding, ExecutionContext, FindingOrigin, Language, SourceLocation,
};

use super::commands::commands;
use super::expansion::is_expanded;
use super::shell_input::{Input, is_process};

/// A command that builds the code it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RuntimeCode {
    pub(super) evidence: &'static str,
    /// The word that names the shell or `source`.
    pub(super) word: usize,
    /// Where the code comes from.
    origin: CodeOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeOrigin {
    /// A new shell's input.
    ShellInput,
    /// A shell's `-c` string.
    CommandString,
    /// A file or stream this shell reads into itself.
    Source,
}

impl RuntimeCode {
    /// Whether this starts a process that no other rule reports.
    /// [`command_string`] reports a `-c` string, and `source` starts none.
    pub(super) fn starts_process(self) -> bool {
        self.origin == CodeOrigin::ShellInput
    }
}

/// How each shell reads in evidence: fed by a pipe, by a process, by a string.
const SHELLS: [(&str, [&str; 3]); 3] = [
    ("sh", ["| sh", "sh <()", "sh -c"]),
    ("bash", ["| bash", "bash <()", "bash -c"]),
    ("zsh", ["| zsh", "zsh <()", "zsh -c"]),
];

/// Programs that run the command their arguments state.
const WRAPPERS: [&str; 6] = ["sudo", "env", "command", "exec", "nohup", "timeout"];

/// The wrappers that take one operand before the command, as `timeout 60`
/// takes its duration.
const WRAPPER_OPERANDS: [&str; 1] = ["timeout"];

/// The options of a wrapper that take a value.
const WRAPPER_VALUES: [(&str, &[&str]); 3] = [
    ("sudo", &["-u", "-g", "--user", "--group"]),
    ("env", &["-u", "--unset", "-C", "--chdir"]),
    ("timeout", &["-s", "--signal", "-k", "--kill-after"]),
];

/// Whether `option` of `wrapper` takes the next word as its value.
fn takes_value(wrapper: &str, option: &str) -> bool {
    WRAPPER_VALUES
        .iter()
        .any(|&(name, options)| name == wrapper && options.contains(&option))
}

/// What a command made of `words` runs, if it is code built at runtime.
pub(super) fn runtime_code(words: &[&str], piped: bool) -> Option<RuntimeCode> {
    let word = program(words)?;
    let name = base_name(words[word]);
    let arguments = &words[word + 1..];
    if matches!(name, "source" | ".") {
        return sourced(arguments).map(|evidence| RuntimeCode {
            evidence,
            word,
            origin: CodeOrigin::Source,
        });
    }
    let (_, [fed, substituted, string]) = SHELLS.iter().find(|(shell, _)| *shell == name)?;
    let (evidence, origin) = match Input::of(arguments) {
        Input::String(command) if is_expanded(command) => (string, CodeOrigin::CommandString),
        Input::File(file) if is_process(file) => (substituted, CodeOrigin::ShellInput),
        Input::Standard if piped => (fed, CodeOrigin::ShellInput),
        Input::String(_) | Input::File(_) | Input::Standard => return None,
    };
    Some(RuntimeCode {
        evidence,
        word,
        origin,
    })
}

/// The index of the word that names the program, past assignments and
/// wrappers.
fn program(words: &[&str]) -> Option<usize> {
    let mut wrapper: Option<&str> = None;
    let mut value = false;
    let mut operand = false;
    for (index, &word) in words.iter().enumerate() {
        let skips = std::mem::take(&mut value)
            || is_assignment(word)
            || (wrapper.is_some() && word.starts_with('-'));
        if skips {
            value = wrapper.is_some_and(|wrapper| takes_value(wrapper, word));
            continue;
        }
        if std::mem::take(&mut operand) {
            continue;
        }
        let name = base_name(word);
        match WRAPPERS.contains(&name) {
            true => {
                wrapper = Some(name);
                operand = WRAPPER_OPERANDS.contains(&name);
            }
            false => return Some(index),
        }
    }
    None
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn base_name(program: &str) -> &str {
    program.rsplit('/').next().unwrap_or(program)
}

/// A command that hands a shell a `-c` string, past assignments and
/// wrappers: the evidence and the word that names the shell. A shell stops
/// reading options at its script, so a `-c`-like word after the script is the
/// script's own.
pub(super) fn command_string(words: &[&str]) -> Option<(&'static str, usize)> {
    let word = program(words)?;
    let name = base_name(words[word]);
    let (_, [_, _, string]) = SHELLS.iter().find(|(shell, _)| *shell == name)?;
    let arguments = words.get(word + 1..).unwrap_or_default();
    matches!(Input::of(arguments), Input::String(_)).then_some((string, word))
}

/// The evidence of a `source` whose file is written as it runs.
fn sourced(arguments: &[&str]) -> Option<&'static str> {
    match arguments.first()? {
        file if is_process(file) => Some("source <()"),
        &"/dev/stdin" => Some("source /dev/stdin"),
        _ => None,
    }
}

/// Report the commands of one line that build the code they run.
pub(super) fn detect_line(
    path: &Arc<str>,
    line: &str,
    line_num: usize,
    findings: &mut Vec<CapabilityFinding>,
) {
    for (code, column) in codes(line) {
        let process = code.starts_process().then_some(Capability::ProcessExec);
        findings.extend(
            [Some(Capability::DynamicCode), process]
                .into_iter()
                .flatten()
                .map(|capability| finding(path, (line_num, column), capability, code.evidence)),
        );
    }
    findings.extend(command_strings(line).into_iter().map(|(evidence, column)| {
        finding(path, (line_num, column), Capability::ProcessExec, evidence)
    }));
}

/// Report the same for a line of a recipe, whose context is `context`. The
/// caller has blanked the tool's own prefix, so columns are the line's.
///
/// `make` expands a `$` before any shell sees it, so a command string proves
/// nothing here. The recipe table reports the shells themselves.
pub(crate) fn detect_recipe_runtime_code(
    path: &Arc<str>,
    line: &str,
    line_num: usize,
    context: ExecutionContext,
    findings: &mut Vec<CapabilityFinding>,
) {
    let built = codes(line)
        .into_iter()
        .filter(|(code, _)| code.origin != CodeOrigin::CommandString)
        .map(|(code, column)| (Capability::DynamicCode, code.evidence, column));
    let strings = command_strings(line)
        .into_iter()
        .map(|(evidence, column)| (Capability::ProcessExec, evidence, column));
    findings.extend(
        built
            .chain(strings)
            .map(|(capability, evidence, column)| CapabilityFinding {
                execution_context: Some(context),
                ..finding(path, (line_num, column), capability, evidence)
            }),
    );
}

/// Each command of `line` that hands a shell a `-c` string: the evidence, and
/// the byte the shell's name starts at.
fn command_strings(line: &str) -> Box<[(&'static str, usize)]> {
    commands(line)
        .iter()
        .filter_map(|command| {
            let words: Box<[&str]> = command.words.iter().map(|&(_, word)| word).collect();
            let (evidence, word) = command_string(&words)?;
            let &(column, _) = command.words.get(word)?;
            Some((evidence, column))
        })
        .collect()
}

/// Each command of `line` that builds its code, and the byte it starts at.
fn codes(line: &str) -> Box<[(RuntimeCode, usize)]> {
    commands(line)
        .iter()
        .filter_map(|command| {
            let words: Box<[&str]> = command.words.iter().map(|&(_, word)| word).collect();
            let code = runtime_code(&words, command.piped)?;
            let &(column, _) = command.words.get(code.word)?;
            Some((code, column))
        })
        .collect()
}

/// The clock variables Bash keeps.
pub(super) const CLOCK_VARIABLES: [&str; 2] = ["EPOCHSECONDS", "EPOCHREALTIME"];

/// Report each clock variable one line expands, as `$NAME`, `${NAME}`, or a
/// bare name in arithmetic.
pub(super) fn detect_clock_variables(
    path: &Arc<str>,
    line: &str,
    line_num: usize,
    findings: &mut Vec<CapabilityFinding>,
) {
    for name in CLOCK_VARIABLES {
        let expansions = line.match_indices(name).filter_map(|(at, _)| {
            let before = &line[..at];
            let braces = usize::from(before.ends_with('{'));
            let dollar = before[..before.len() - braces].ends_with('$');
            let ends = !line[at + name.len()..].starts_with(continues_a_name);
            let bare = !before.ends_with(continues_a_name) && in_arithmetic(before);
            match (dollar, bare) {
                (true, _) if ends => Some(at - braces - 1),
                (false, true) if ends => Some(at),
                _ => None,
            }
        });
        findings.extend(
            expansions
                .map(|column| finding(path, (line_num, column), Capability::SystemTime, name)),
        );
    }
}

fn continues_a_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// Whether the text `before` a name leaves it inside `((`, where a bare name
/// reads its variable.
fn in_arithmetic(before: &str) -> bool {
    before
        .rfind("((")
        .is_some_and(|open| !before[open..].contains("))"))
}

fn finding(
    path: &Arc<str>,
    (row, column): (usize, usize),
    capability: Capability,
    evidence: &str,
) -> CapabilityFinding {
    CapabilityFinding {
        capability,
        location: SourceLocation {
            file: Arc::clone(path),
            line: row + 1,
            column: column + 1,
        },
        evidence: Arc::from(evidence),
        origin: Some(FindingOrigin::CodeSite),
        language: Some(Language::Bash),
        execution_context: None,
        reachable: None,
    }
}
