//! The line scan: the fallback for a build that links no JavaScript or
//! TypeScript grammar, or a source the parser returned no tree for.
//!
//! It reads `require('m')`, `import … from 'm'`, and a side-effect
//! `import 'm'` from one line each. It cannot tell code from a comment, so it
//! never runs beside the tree tier.

use std::sync::Arc;

use pedant_types::{CapabilityFinding, FindingOrigin, Language, SourceLocation};

use super::patterns::module_pattern;

/// Extract the module name from a `require('module')` or `require("module")` call.
fn extract_require_module(line: &str) -> Option<&str> {
    let pos = line.find("require(")?;
    let after = &line[pos + 8..];
    extract_quoted(after)
}

/// Extract the module name from an ES import statement.
///
/// Handles `import ... from 'module'` and side-effect `import 'module'`.
fn extract_es_import_module(line: &str) -> Option<&str> {
    // `import ... from 'module'`
    if let Some(pos) = line.find(" from ") {
        let after = &line[pos + 6..];
        return extract_quoted(after.trim_start());
    }
    // Side-effect: `import 'module'`
    let after = line.strip_prefix("import ")?;
    extract_quoted(after.trim_start())
}

/// Pull the content of a single- or double-quoted string from the start of `s`.
fn extract_quoted(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let quote = match bytes.first()? {
        q @ (b'\'' | b'"') => *q,
        _ => return None,
    };
    let end = bytes[1..].iter().position(|&b| b == quote)?;
    Some(&s[1..1 + end])
}

pub(super) fn detect_imports(
    path: &Arc<str>,
    source: &str,
    language: Language,
    findings: &mut Vec<CapabilityFinding>,
) {
    for (line_num, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        let module = extract_require_module(trimmed).or_else(|| {
            trimmed
                .starts_with("import")
                .then(|| extract_es_import_module(trimmed))
                .flatten()
        });

        let name = match module {
            Some(n) => n,
            None => continue,
        };

        if let Some((pattern, capability)) = module_pattern(name) {
            findings.push(CapabilityFinding {
                capability,
                location: SourceLocation {
                    file: Arc::clone(path),
                    line: line_num + 1,
                    column: 1,
                },
                evidence: Arc::from(pattern),
                origin: Some(FindingOrigin::Import),
                language: Some(language),
                execution_context: None,
                reachable: None,
            });
        }
    }
}
