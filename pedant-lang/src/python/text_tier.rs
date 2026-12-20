//! What a scan of single lines finds.

use std::sync::Arc;

use pedant_types::{CapabilityFinding, FindingOrigin, Language, SourceLocation};

use super::patterns::{
    BUILTINS, CALL_SITE_PATTERNS, CLOCK_PATTERNS, DYNAMIC_CODE_PATTERNS, MODULE_KEYWORD, Row,
    import_pattern, is_build_module, loads_a_named_module,
};
use crate::string_analysis::detect_call_sites;

/// Scan for the call sites both tiers read from lines.
pub(super) fn detect_shared_calls(
    path: &Arc<str>,
    source: &str,
    findings: &mut Vec<CapabilityFinding>,
) {
    scan(path, source, CALL_SITE_PATTERNS, starts_a_name, findings);
}

/// Scan for the rest, in a source no tree reads.
pub(super) fn detect_calls(path: &Arc<str>, source: &str, findings: &mut Vec<CapabilityFinding>) {
    detect_shared_calls(path, source, findings);
    scan(path, source, CLOCK_PATTERNS, starts_a_name, findings);
    scan(
        path,
        source,
        DYNAMIC_CODE_PATTERNS,
        names_a_dynamic_row,
        findings,
    );
}

fn scan(
    path: &Arc<str>,
    source: &str,
    rows: &[Row],
    admits: fn(&str, usize, &str) -> bool,
    findings: &mut Vec<CapabilityFinding>,
) {
    detect_call_sites(path, source, rows, admits, Language::Python, findings);
}

/// Whether the match at `at` starts a name, not the tail of a longer one:
/// `urlopen(` is not `open(`.
fn starts_a_name(line: &str, at: usize, _pattern: &str) -> bool {
    !line[..at]
        .chars()
        .next_back()
        .is_some_and(|before| before.is_alphanumeric() || before == '_')
}

/// Whether the match at `at` is a row of its own: a whole name, no method of
/// another object, and for an import call, one that computes its module.
fn names_a_dynamic_row(line: &str, at: usize, pattern: &str) -> bool {
    let before = &line[..at];
    let is_method = before.ends_with('.') && !before.ends_with(BUILTINS);
    let is_import = loads_a_named_module(pattern.trim_end_matches('('))
        && starts_with_one_literal(&line[at + pattern.len()..]);
    starts_a_name(line, at, pattern) && !is_method && !is_import && !is_definition(before)
}

/// Whether `before` is the head of a definition: `def compile(`.
fn is_definition(before: &str) -> bool {
    before.split_whitespace().next_back() == Some("def")
}

/// Whether `arguments` opens with one plain string literal and nothing joined
/// to it.
fn starts_with_one_literal(arguments: &str) -> bool {
    let arguments = arguments.trim_start();
    let arguments = arguments
        .strip_prefix(MODULE_KEYWORD)
        .and_then(|rest| rest.trim_start().strip_prefix('='))
        .map_or(arguments, str::trim_start);
    let Some(quote) = arguments.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return false;
    };
    arguments[1..]
        .split_once(quote)
        .is_some_and(|(_, rest)| rest.trim_start().starts_with([')', ',']))
}

/// The first word of an import clause: the module it names.
fn leading_word(clause: &str) -> Option<&str> {
    clause
        .split(|character: char| character.is_whitespace() || character == ';')
        .find(|word| !word.is_empty())
}

/// The rest of `line` after `keyword` and the whitespace that ends it, or
/// `None` when `line` does not start with `keyword` as a whole word.
fn keyword_clause<'line>(line: &'line str, keyword: &str) -> Option<&'line str> {
    line.strip_prefix(keyword)
        .filter(|rest| rest.starts_with(char::is_whitespace))
}

/// The modules a one-line import statement names: each module of
/// `import a, b as c`, or the source module of `from a import b`.
fn imported_modules(line: &str) -> Box<[&str]> {
    let trimmed = line.trim();
    match (
        keyword_clause(trimmed, "import"),
        keyword_clause(trimmed, "from"),
    ) {
        (Some(names), _) => names.split(',').filter_map(leading_word).collect(),
        (_, Some(rest)) => leading_word(rest).into_iter().collect(),
        _ => Box::new([]),
    }
}

/// Emit a finding for each import a row names, and say whether any import is
/// of the build library.
pub(super) fn detect_imports(
    path: &Arc<str>,
    source: &str,
    findings: &mut Vec<CapabilityFinding>,
) -> bool {
    let mut imports_build_module = false;
    for (line_num, line) in source.lines().enumerate() {
        let modules = imported_modules(line);
        imports_build_module |= modules.iter().any(|module| is_build_module(module));
        modules
            .iter()
            .filter_map(|module| import_pattern(module))
            .for_each(|(pattern, capability)| {
                findings.push(CapabilityFinding {
                    capability,
                    location: SourceLocation {
                        file: Arc::clone(path),
                        line: line_num + 1,
                        column: 1,
                    },
                    evidence: Arc::from(pattern),
                    origin: Some(FindingOrigin::Import),
                    language: Some(Language::Python),
                    execution_context: None,
                    reachable: None,
                });
            });
    }
    imports_build_module
}
