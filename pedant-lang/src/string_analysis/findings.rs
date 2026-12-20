//! Finding construction shared by language-specific scanners.

use std::sync::Arc;

use pedant_types::{Capability, CapabilityFinding, FindingOrigin, Language, SourceLocation};

use super::evidence::{KEY_MATERIAL_CHECKS, STRING_LITERAL_CHECKS, truncate_evidence};

/// Whether module `name` is module `pattern` or one of its submodules, where
/// `separator` joins a module path's segments (`/` in JavaScript and Go, `.` in
/// Python). A name that only begins with the pattern is another module.
pub(crate) fn matches_module_prefix(name: &str, pattern: &str, separator: u8) -> bool {
    name.strip_prefix(pattern)
        .is_some_and(|rest| rest.is_empty() || rest.as_bytes().first() == Some(&separator))
}

/// Report the first match of each row on each line that `admits` accepts.
///
/// `admits` reads the line, where the match starts, and the pattern. A table
/// whose rows match anywhere passes [`anywhere`].
pub(crate) fn detect_call_sites(
    path: &Arc<str>,
    source: &str,
    patterns: &[(&str, Capability, &str)],
    admits: fn(&str, usize, &str) -> bool,
    language: Language,
    findings: &mut Vec<CapabilityFinding>,
) {
    source.lines().enumerate().for_each(|(line_number, line)| {
        patterns
            .iter()
            .filter_map(|&(pattern, capability, evidence)| {
                line.match_indices(pattern)
                    .map(|(column, _)| column)
                    .find(|&column| admits(line, column, pattern))
                    .map(|column| (column, capability, evidence))
            })
            .for_each(|(column, capability, evidence)| {
                findings.push(CapabilityFinding {
                    capability,
                    location: SourceLocation {
                        file: Arc::clone(path),
                        line: line_number + 1,
                        column: column + 1,
                    },
                    evidence: Arc::from(evidence),
                    origin: Some(FindingOrigin::CodeSite),
                    language: Some(language),
                    execution_context: None,
                    reachable: None,
                });
            });
    });
}

/// Admit a match wherever it is in the line.
pub(crate) fn anywhere(_line: &str, _at: usize, _pattern: &str) -> bool {
    true
}

/// Whether an endpoint literal reports `network`.
///
/// An explicit policy rather than an execution context: the rule holds for
/// Kotlin and for Python's `setup.py`, so a language that later tags a build
/// hook keeps reporting endpoints until it states otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndpointLiterals {
    /// A URL or address literal is a place the code may connect to.
    Report,
    /// A URL or address literal is configuration something else resolves, as
    /// in a build script. Key material still reports.
    Ignore,
}

impl EndpointLiterals {
    /// Whether this policy admits a literal check that reports `capability`.
    /// The endpoint check is the one that reports `network`.
    fn admits(self, capability: Capability) -> bool {
        self == Self::Report || capability != Capability::Network
    }
}

pub(crate) fn detect_string_literal_findings(
    path: &Arc<str>,
    literals: &[(Box<str>, usize, usize)],
    language: Language,
    endpoints: EndpointLiterals,
    findings: &mut Vec<CapabilityFinding>,
) {
    literals.iter().for_each(|(value, line, column)| {
        if let Some(&(_, capability, project)) = STRING_LITERAL_CHECKS
            .iter()
            .filter(|&&(_, capability, _)| endpoints.admits(capability))
            .find(|&&(checker, _, _)| checker(value))
        {
            let evidence = project(value);
            findings.push(CapabilityFinding {
                capability,
                location: SourceLocation {
                    file: Arc::clone(path),
                    line: *line,
                    column: *column,
                },
                evidence: Arc::from(evidence.as_ref()),
                origin: Some(FindingOrigin::StringLiteral),
                language: Some(language),
                execution_context: None,
                reachable: None,
            });
        }

        if KEY_MATERIAL_CHECKS.iter().any(|check| check(value)) {
            let evidence = truncate_evidence(value);
            findings.push(CapabilityFinding {
                capability: Capability::Crypto,
                location: SourceLocation {
                    file: Arc::clone(path),
                    line: *line,
                    column: *column,
                },
                evidence: Arc::from(evidence.as_ref()),
                origin: Some(FindingOrigin::StringLiteral),
                language: Some(language),
                execution_context: None,
                reachable: None,
            });
        }
    });
}

pub(crate) fn is_shell_command_boundary(
    line: &str,
    position: usize,
    pattern: &str,
    extra_after: &[u8],
) -> bool {
    let before_ok = match position {
        0 => true,
        _ => matches!(
            line.as_bytes()[position - 1],
            b' ' | b'\t' | b'|' | b';' | b'`' | b'(' | b'&'
        ),
    };
    let after_position = position + pattern.len();
    let after_ok = match line.as_bytes().get(after_position) {
        None => true,
        Some(byte) => {
            matches!(byte, b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b')')
                || extra_after.contains(byte)
        }
    };
    before_ok && after_ok
}
