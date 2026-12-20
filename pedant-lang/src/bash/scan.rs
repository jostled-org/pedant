//! Which tier reads a Bash source, and the commands each one finds.

use std::sync::Arc;

// Grammar selection, traversal, and the node type the AST signatures below name
// all come from `pedant-syntax`, which owns the grammar and the parser version.
// Naming the node type through a second `tree-sitter` dependency here would pin
// the same crate twice. One gated import serves the whole module: every helper
// below sits under the same feature, so repeating the `use` inside each one
// restates that gate without narrowing anything.
#[cfg(feature = "ts-bash")]
use pedant_syntax::{
    SyntaxLanguage,
    tree_sitter::{self, ParsedSyntax, node_text, parse_bound},
};
use pedant_types::{
    Capability, CapabilityAnalysis, CapabilityFinding, FindingOrigin, Language, SourceLocation,
};

use super::patterns::COMMAND_PATTERNS;
#[cfg(feature = "ts-bash")]
use super::runtime_code::{CLOCK_VARIABLES, command_string, runtime_code};
use super::runtime_code::{detect_clock_variables, detect_line};
use crate::attribution;
#[cfg(feature = "ts-bash")]
use crate::held::walk_held;
use crate::string_analysis::{
    EndpointLiterals, QuotedDialect, detect_string_literal_findings, is_shell_command_boundary,
    scan_string_literals,
};

/// Analyze Bash source for capabilities, and attribute them to callables.
///
/// The structured tier binds one parse session, uses it for detection, and
/// hands it to attribution. A build without the grammar, and a parser that
/// produced no tree, take the text tier and report attribution as unavailable.
pub(crate) fn analyze(path: &Arc<str>, source: &str) -> CapabilityAnalysis {
    let mut findings = Vec::new();

    #[cfg(feature = "ts-bash")]
    let bound = ts_analyze(path, source, &mut findings);

    // No grammar in this build, so no session can exist and the text tier is
    // the only path.
    #[cfg(not(feature = "ts-bash"))]
    let bound: Option<()> = None;

    if bound.is_none() {
        analyze_regex(path, source, &mut findings);
    }

    // Python, JavaScript, and Go all end here, and Bash literals hold the same
    // evidence: a hard-coded endpoint, a PEM block, an `AKIA…` credential. The
    // scanner skips `#` comments, which shell shares — but only at a word
    // start, so `$#` and `${var##*/}` keep the rest of their line as code.
    let literals = scan_string_literals(source, QuotedDialect::Shell);
    detect_string_literal_findings(
        path,
        &literals,
        Language::Bash,
        EndpointLiterals::Report,
        &mut findings,
    );

    #[cfg(feature = "ts-bash")]
    let analysis = attribution::symbols::seal(bound, Language::Bash, findings.into_boxed_slice());
    #[cfg(not(feature = "ts-bash"))]
    let analysis = attribution::envelope::unavailable(findings.into_boxed_slice());
    analysis
}

fn analyze_regex(path: &Arc<str>, source: &str, findings: &mut Vec<CapabilityFinding>) {
    for (line_num, line) in source.lines().enumerate() {
        let trimmed = line.trim();

        // Skip comments and empty lines.
        match trimmed.as_bytes().first() {
            None | Some(b'#') => continue,
            _ => {}
        }

        detect_commands(path, trimmed, line_num, findings);
        detect_line(path, trimmed, line_num, findings);
        detect_clock_variables(path, trimmed, line_num, findings);
    }
}

/// Check whether a command pattern appears at a word boundary in the line.
///
/// A command is at a word boundary when it is preceded by nothing, whitespace,
/// a pipe `|`, a semicolon `;`, backtick, `$(`, or `&&`/`||`.
/// Bash commands also allow `=` after the match (for `export NAME=...`).
fn detect_commands(
    path: &Arc<str>,
    line: &str,
    line_num: usize,
    findings: &mut Vec<CapabilityFinding>,
) {
    detect_commands_with_patterns(path, line, line_num, &COMMAND_PATTERNS, None, findings);
}

pub(crate) fn detect_commands_with_patterns(
    path: &Arc<str>,
    line: &str,
    line_num: usize,
    patterns: &[(&str, Capability)],
    context: Option<pedant_types::ExecutionContext>,
    findings: &mut Vec<CapabilityFinding>,
) {
    for &(pattern, capability) in patterns {
        let boundary = line
            .match_indices(pattern)
            .find(|&(abs_pos, _)| is_shell_command_boundary(line, abs_pos, pattern, b"="))
            .map(|(abs_pos, _)| abs_pos);
        if let Some(abs_pos) = boundary {
            findings.push(CapabilityFinding {
                capability,
                location: SourceLocation {
                    file: Arc::clone(path),
                    line: line_num + 1,
                    column: abs_pos + 1,
                },
                evidence: Arc::from(pattern),
                origin: Some(FindingOrigin::CodeSite),
                language: Some(Language::Bash),
                execution_context: context,
                reachable: None,
            });
        }
    }
}

// ── Tree-sitter structured extraction ──────────────────────────────────

/// Tree-sitter Bash analysis: binds one parse session and walks `command_name`
/// nodes for structured command detection.
///
/// `None` means no tree: the caller owes the file its text-tier scan. The
/// session travels back rather than dying here, because attribution asks it the
/// same questions detection just did.
#[cfg(feature = "ts-bash")]
fn ts_analyze<'source>(
    path: &Arc<str>,
    source: &'source str,
    findings: &mut Vec<CapabilityFinding>,
) -> Option<ParsedSyntax<'source>> {
    let parsed = parse_bound(source, SyntaxLanguage::Bash)?;
    ts_extract_commands(parsed.root(), source.as_bytes(), path, findings);
    Some(parsed)
}

/// Walk the AST extracting command capabilities.
///
/// Handles five patterns:
/// 1. Simple commands: `curl`, `wget`, `openssl`, etc.
/// 2. Shell-exec patterns: `bash -c` / `sh -c`
/// 3. Shells that run code built at runtime: `curl … | bash`
/// 4. Export declarations: `export NAME=...`
/// 5. Clock variables: `$EPOCHSECONDS`
#[cfg(feature = "ts-bash")]
fn ts_extract_commands(
    root: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    walk_held(root, |node, holders| match node.kind() {
        "command" => {
            ts_handle_command(node, source, path, findings);
            ts_handle_runtime_code(node, holders, source, path, findings);
        }
        "declaration_command" => ts_handle_declaration(node, source, path, findings),
        "variable_name" => ts_handle_variable(node, holders, source, path, findings),
        _ => {}
    });
}

/// Handle a `command` node: extract the command name and match capabilities.
#[cfg(feature = "ts-bash")]
fn ts_handle_command(
    node: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    let name_node = match node.child_by_field_name("name") {
        Some(n) => n,
        None => return,
    };
    let cmd = node_text(name_node, source);

    // A shell given a `-c` string, also through a wrapper or a path.
    let mut cursor = node.walk();
    let words: Box<[&str]> = node
        .named_children(&mut cursor)
        .map(|part| node_text(part, source))
        .collect();
    if let Some((evidence, _)) = command_string(&words) {
        emit_ts_finding(path, node, evidence, Capability::ProcessExec, findings);
        return;
    }
    if matches!(cmd, "bash" | "sh" | "zsh") {
        return;
    }

    // Look the command name up in the shared table. A `command` node's name is
    // one word, and the table holds single names only — a `-c` string is
    // decided above by the command's words — so one table serves both
    // scanners instead of a second copy drifting from the first.
    // `("export", EnvAccess)` is reachable here for the same reason it is in the
    // table at all, but `export` parses as `declaration_command` rather than
    // `command`, so `ts_handle_declaration` stays its only emitter.
    // `eval` has two rows, because it runs code and builds it.
    for &(pattern, capability) in COMMAND_PATTERNS.iter().filter(|(name, _)| cmd == *name) {
        emit_ts_finding(path, node, pattern, capability, findings);
    }
}

/// Handle a command that builds the code it runs. Its words decide, and
/// whether a pipe feeds it.
#[cfg(feature = "ts-bash")]
fn ts_handle_runtime_code(
    command: tree_sitter::Node<'_>,
    holders: &[tree_sitter::Node<'_>],
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    let mut cursor = command.walk();
    let parts: Box<[tree_sitter::Node<'_>]> = command.named_children(&mut cursor).collect();
    let words: Box<[&str]> = parts.iter().map(|&part| node_text(part, source)).collect();
    let Some(code) = runtime_code(&words, is_piped(command, holders)) else {
        return;
    };
    let Some(&shell) = parts.get(code.word) else {
        return;
    };
    emit_ts_finding(
        path,
        shell,
        code.evidence,
        Capability::DynamicCode,
        findings,
    );
    if code.starts_process() {
        emit_ts_finding(
            path,
            shell,
            code.evidence,
            Capability::ProcessExec,
            findings,
        );
    }
}

/// Whether a pipe feeds `command`: it is in a pipeline, and not first.
#[cfg(feature = "ts-bash")]
fn is_piped(command: tree_sitter::Node<'_>, holders: &[tree_sitter::Node<'_>]) -> bool {
    let mut stage = command;
    for &holder in holders.iter().rev() {
        match holder.kind() {
            "redirected_statement" => stage = holder,
            "pipeline" => return holder.named_child(0) != Some(stage),
            _ => return false,
        }
    }
    false
}

/// Handle the name a parameter expansion reads.
#[cfg(feature = "ts-bash")]
fn ts_handle_variable(
    name: tree_sitter::Node<'_>,
    holders: &[tree_sitter::Node<'_>],
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    let expansion = holders
        .last()
        .filter(|holder| matches!(holder.kind(), "simple_expansion" | "expansion"))
        .copied()
        .or_else(|| {
            holders
                .iter()
                .any(|&holder| is_arithmetic(holder))
                .then_some(name)
        });
    let text = node_text(name, source);
    let clock = CLOCK_VARIABLES.iter().find(|clock| **clock == text);
    if let (Some(read), Some(clock)) = (expansion, clock) {
        emit_ts_finding(path, read, clock, Capability::SystemTime, findings);
    }
}

/// Whether `node` is arithmetic, where a bare name reads its variable:
/// `$(( ))`, `$[ ]`, or a `(( ))` command.
#[cfg(feature = "ts-bash")]
fn is_arithmetic(node: tree_sitter::Node<'_>) -> bool {
    match node.kind() {
        "arithmetic_expansion" => true,
        "compound_statement" => node.child(0).is_some_and(|open| open.kind() == "(("),
        _ => false,
    }
}

/// Handle a `declaration_command` node (e.g., `export NAME=value`).
#[cfg(feature = "ts-bash")]
fn ts_handle_declaration(
    node: tree_sitter::Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
) {
    // The first child of a declaration_command is the keyword (export, declare, local, etc.)
    let keyword = match node.child(0) {
        Some(k) => node_text(k, source),
        None => return,
    };
    if keyword == "export" {
        emit_ts_finding(path, node, "export", Capability::EnvAccess, findings);
    }
}

/// Emit a capability finding from a tree-sitter node position.
#[cfg(feature = "ts-bash")]
fn emit_ts_finding(
    path: &Arc<str>,
    node: tree_sitter::Node<'_>,
    evidence: &str,
    capability: Capability,
    findings: &mut Vec<CapabilityFinding>,
) {
    let pos = node.start_position();
    findings.push(CapabilityFinding {
        capability,
        location: SourceLocation {
            file: Arc::clone(path),
            line: pos.row + 1,
            column: pos.column + 1,
        },
        evidence: Arc::from(evidence),
        origin: Some(FindingOrigin::CodeSite),
        language: Some(Language::Bash),
        execution_context: None,
        reachable: None,
    });
}
