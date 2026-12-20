//! Python capability detection via source-text scanning.
//!
//! When the `ts-python` feature is enabled, import detection uses tree-sitter
//! for structured AST extraction. This handles aliased imports (`import X as Y`)
//! and multi-line imports accurately. Falls back to regex when disabled.

#[cfg(feature = "ts-python")]
use std::collections::BTreeMap;
use std::sync::Arc;

// Grammar selection, traversal, and the node type the AST signatures below name
// all come from `pedant-syntax`, which owns the grammar and the parser version.
// Naming the node type through a second `tree-sitter` dependency here would pin
// the same crate twice. One gated import serves the whole module: every helper
// below sits under the same feature, so repeating the `use` inside each one
// restates that gate without narrowing anything.
#[cfg(feature = "ts-python")]
use pedant_syntax::{
    SyntaxLanguage,
    tree_sitter::{self, ParsedSyntax, node_text, parse_bound, walk_descendants},
};
use pedant_types::{
    Capability, CapabilityAnalysis, CapabilityFinding, FindingOrigin, Language, SourceLocation,
};

use crate::attribution;
use crate::string_analysis::{
    EndpointLiterals, QuotedDialect, detect_call_sites, detect_string_literal_findings,
    matches_module_prefix, scan_string_literals,
};

/// Import-level pattern: a module, whole or as the package of a submodule,
/// mapped to capability.
const IMPORT_PATTERNS: &[(&str, Capability)] = &[
    // Network
    ("socket", Capability::Network),
    ("socketserver", Capability::Network),
    ("urllib", Capability::Network),
    ("requests", Capability::Network),
    ("httpx", Capability::Network),
    ("aiohttp", Capability::Network),
    // Process execution
    ("subprocess", Capability::ProcessExec),
    // Env access
    ("dotenv", Capability::EnvAccess),
    // Crypto
    ("cryptography", Capability::Crypto),
    ("hashlib", Capability::Crypto),
    ("hmac", Capability::Crypto),
    ("Crypto", Capability::Crypto),
    // FFI
    ("ctypes", Capability::Ffi),
    ("cffi", Capability::Ffi),
];

/// Call-site pattern: text fragment that indicates a capability.
const CALL_SITE_PATTERNS: &[(&str, Capability, &str)] = &[
    ("os.system(", Capability::ProcessExec, "os.system"),
    ("os.execl(", Capability::ProcessExec, "os.exec*"),
    ("os.execle(", Capability::ProcessExec, "os.exec*"),
    ("os.execlp(", Capability::ProcessExec, "os.exec*"),
    ("os.execlpe(", Capability::ProcessExec, "os.exec*"),
    ("os.execv(", Capability::ProcessExec, "os.exec*"),
    ("os.execve(", Capability::ProcessExec, "os.exec*"),
    ("os.execvp(", Capability::ProcessExec, "os.exec*"),
    ("os.execvpe(", Capability::ProcessExec, "os.exec*"),
    ("os.environ", Capability::EnvAccess, "os.environ"),
    ("os.getenv(", Capability::EnvAccess, "os.getenv"),
    ("open(", Capability::FileRead, "open()"),
    ("shutil.copy(", Capability::FileWrite, "shutil.copy"),
    ("shutil.copy2(", Capability::FileWrite, "shutil.copy"),
    ("shutil.copytree(", Capability::FileWrite, "shutil.copy"),
    ("shutil.move(", Capability::FileWrite, "shutil.move"),
    ("shutil.rmtree(", Capability::FileWrite, "shutil.rmtree"),
];

/// Analyze Python source for capabilities, and attribute them to callables.
///
/// The structured tier binds one parse session, uses it for detection, and
/// hands it to attribution. A build without the grammar, and a parser that
/// produced no tree, take the text tier and report attribution as unavailable.
pub(crate) fn analyze(path: &Arc<str>, source: &str) -> CapabilityAnalysis {
    let mut findings = Vec::new();

    #[cfg(feature = "ts-python")]
    let bound = ts_analyze(path, source, &mut findings);

    // No grammar in this build, so no session can exist and the text tier is
    // the only path.
    #[cfg(not(feature = "ts-python"))]
    let bound: Option<()> = None;

    if bound.is_none() {
        detect_imports(path, source, &mut findings);
        detect_call_sites(
            path,
            source,
            CALL_SITE_PATTERNS,
            Language::Python,
            &mut findings,
        );
    }

    // Python ends a line at any unquoted `#`, including one with no space in
    // front of it: `x=1#note` is a comment. A tripled quote opens a string that
    // spans lines.
    let literals = scan_string_literals(source, QuotedDialect::Python);
    detect_string_literal_findings(
        path,
        &literals,
        Language::Python,
        EndpointLiterals::Report,
        &mut findings,
    );

    #[cfg(feature = "ts-python")]
    let analysis = attribution::symbols::seal(bound, Language::Python, findings.into_boxed_slice());
    #[cfg(not(feature = "ts-python"))]
    let analysis = attribution::envelope::unavailable(findings.into_boxed_slice());
    analysis
}

/// Python joins a module path's segments with `.`.
const MODULE_SEPARATOR: u8 = b'.';

/// The import pattern that names `module` whole or as its package.
///
/// Both tiers and the alias resolver ask this one question, so one file gives
/// one answer whichever tier reads it.
fn import_pattern(module: &str) -> Option<(&'static str, Capability)> {
    IMPORT_PATTERNS
        .iter()
        .copied()
        .find(|&(pattern, _)| matches_module_prefix(module, pattern, MODULE_SEPARATOR))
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

fn detect_imports(path: &Arc<str>, source: &str, findings: &mut Vec<CapabilityFinding>) {
    for (line_num, line) in source.lines().enumerate() {
        imported_modules(line)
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
}

// ── Tree-sitter structured extraction ──────────────────────────────────

/// Detect through the Python grammar, returning the session that did it.
///
/// `None` means no tree: the caller owes the file its text-tier scan. The
/// session travels back rather than dying here, because attribution asks it the
/// same questions detection just did.
#[cfg(feature = "ts-python")]
fn ts_analyze<'source>(
    path: &Arc<str>,
    source: &'source str,
    findings: &mut Vec<CapabilityFinding>,
) -> Option<ParsedSyntax<'source>> {
    let parsed = parse_bound(source, SyntaxLanguage::Python)?;
    let bytes = source.as_bytes();
    let root = parsed.root();

    // Phase 1: extract imports and build alias map.
    let mut alias_map = BTreeMap::new();
    ts_extract_imports(root, bytes, path, findings, &mut alias_map);

    // Phase 2: detect call sites (regex patterns + alias-aware calls).
    detect_call_sites(path, source, CALL_SITE_PATTERNS, Language::Python, findings);
    ts_detect_aliased_calls(root, bytes, path, &alias_map, findings);

    Some(parsed)
}

/// Extract imports from tree-sitter AST and build alias map.
#[cfg(feature = "ts-python")]
fn ts_extract_imports(
    root: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
    alias_map: &mut BTreeMap<Box<str>, Box<str>>,
) {
    walk_descendants(root, |node| match node.kind() {
        "import_statement" => {
            ts_process_import_statement(node, source, path, findings, alias_map);
        }
        "import_from_statement" => {
            ts_process_import_from_statement(node, source, path, findings);
        }
        _ => {}
    });
}

/// Process `import X` or `import X as Y` statements.
#[cfg(feature = "ts-python")]
fn ts_process_import_statement(
    node: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
    alias_map: &mut BTreeMap<Box<str>, Box<str>>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let (module_name, alias) = match child.kind() {
            "dotted_name" => (node_text(child, source), None),
            "aliased_import" => {
                let name = child
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source))
                    .unwrap_or("");
                let alias = child
                    .child_by_field_name("alias")
                    .map(|n| node_text(n, source));
                (name, alias)
            }
            _ => continue,
        };

        if let Some(alias_name) = alias {
            alias_map.insert(Box::from(alias_name), Box::from(module_name));
        }

        emit_import_if_matches(module_name, node, path, findings);
    }
}

/// Process `from X import ...` statements.
#[cfg(feature = "ts-python")]
fn ts_process_import_from_statement(
    node: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    let module_node = match node.child_by_field_name("module_name") {
        Some(n) => n,
        None => return,
    };
    let module_name = node_text(module_node, source);
    emit_import_if_matches(module_name, node, path, findings);
}

/// Match a module name against IMPORT_PATTERNS and emit a finding.
#[cfg(feature = "ts-python")]
fn emit_import_if_matches(
    module_name: &str,
    node: tree_sitter::Node<'_>,
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    let Some((pattern, capability)) = import_pattern(module_name) else {
        return;
    };
    let pos = node.start_position();
    findings.push(CapabilityFinding {
        capability,
        location: SourceLocation {
            file: Arc::clone(path),
            line: pos.row + 1,
            column: pos.column + 1,
        },
        evidence: Arc::from(pattern),
        origin: Some(FindingOrigin::Import),
        language: Some(Language::Python),
        execution_context: None,
        reachable: None,
    });
}

/// An `alias.method(...)` call whose receiver resolved to an imported module.
#[cfg(feature = "ts-python")]
struct AliasedCall<'a> {
    /// Original module the alias resolves to, e.g. `requests`.
    module: &'a str,
    /// Attribute invoked on the alias, e.g. `get`.
    method: &'a str,
    /// Alias as written at the call site, e.g. `r`.
    object_name: &'a str,
    line: usize,
    column: usize,
}

/// Resolve an `alias.method(...)` call against the import alias map.
///
/// Yields `None` for any node that is not a call on a known alias.
#[cfg(feature = "ts-python")]
fn resolve_aliased_call<'a>(
    node: tree_sitter::Node<'_>,
    source: &'a [u8],
    alias_map: &'a BTreeMap<Box<str>, Box<str>>,
) -> Option<AliasedCall<'a>> {
    match node.kind() {
        "call" => {}
        _ => return None,
    }
    let func = node.child_by_field_name("function")?;
    // Only handle `alias.method(...)` calls (attribute access on an alias).
    match func.kind() {
        "attribute" => {}
        _ => return None,
    }
    let object = func
        .child_by_field_name("object")
        .filter(|object| object.kind() == "identifier")?;
    let object_name = node_text(object, source);
    let module = alias_map.get(object_name)?.as_ref();
    let method = node_text(func.child_by_field_name("attribute")?, source);
    let pos = node.start_position();

    Some(AliasedCall {
        module,
        method,
        object_name,
        line: pos.row + 1,
        column: pos.column + 1,
    })
}

/// Build a finding located at an aliased call site.
#[cfg(feature = "ts-python")]
fn aliased_finding(
    call: &AliasedCall<'_>,
    path: &Arc<str>,
    capability: Capability,
    evidence: Arc<str>,
) -> CapabilityFinding {
    CapabilityFinding {
        capability,
        location: SourceLocation {
            file: Arc::clone(path),
            line: call.line,
            column: call.column,
        },
        evidence,
        origin: Some(FindingOrigin::CodeSite),
        language: Some(Language::Python),
        execution_context: None,
        reachable: None,
    }
}

/// Detect call sites where the receiver is an aliased import.
///
/// For `import requests as r`, calling `r.get(...)` should produce a Network
/// finding because `r` resolves to `requests`.
#[cfg(feature = "ts-python")]
fn ts_detect_aliased_calls(
    root: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    alias_map: &BTreeMap<Box<str>, Box<str>>,
    findings: &mut Vec<CapabilityFinding>,
) {
    if alias_map.is_empty() {
        return;
    }

    walk_descendants(root, |node| {
        let Some(call) = resolve_aliased_call(node, source, alias_map) else {
            return;
        };

        // CALL_SITE_PATTERNS expect the "module.method(" form.
        let qualified = format!("{}.{}(", call.module, call.method);
        let call_site = CALL_SITE_PATTERNS
            .iter()
            .find(|(pattern, _, _)| qualified.starts_with(pattern));
        if let Some(&(_, capability, evidence)) = call_site {
            findings.push(aliased_finding(
                &call,
                path,
                capability,
                Arc::from(evidence),
            ));
        }

        // The module itself may also carry a capability: `r.get()` where `r` is
        // `requests` yields Network from the import, not just the call site.
        if let Some((_, capability)) = import_pattern(call.module) {
            let evidence = format!("{}.{}", call.object_name, call.method);
            findings.push(aliased_finding(
                &call,
                path,
                capability,
                Arc::from(evidence.as_str()),
            ));
        }
    });
}
