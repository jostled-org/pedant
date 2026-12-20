//! Package manifest and hook-entrypoint analysis.
//!
//! Detects capabilities in files that execute during install or build:
//! - `package.json`: preinstall/install/postinstall hooks
//! - `setup.py`: cmdclass and custom build commands
//! - `pyproject.toml`: custom build backends and backend-path entries
//! - `*.go`: `//go:generate` directives
//! - `Makefile` / `justfile`: build-time commands

use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

use pedant_types::{
    Capability, CapabilityFinding, ExecutionContext, FindingOrigin, Language, SourceLocation,
};

use crate::bash::{
    DYNAMIC_CODE_COMMAND_PATTERNS, NETWORK_COMMAND_PATTERNS, PROCESS_EXEC_COMMAND_PATTERNS,
    detect_commands_with_patterns, detect_recipe_runtime_code,
};

/// Hook script names in `package.json` that execute during install.
const NPM_INSTALL_HOOKS: &[&str] = &["preinstall", "install", "postinstall"];

const HOOK_SHELL_COMMAND_PATTERNS: &[(&str, Capability)] = &[
    ("bash", Capability::ProcessExec),
    ("sh", Capability::ProcessExec),
    ("python", Capability::ProcessExec),
    ("node", Capability::ProcessExec),
];

/// Analyze a manifest or hook-entrypoint file for capability findings.
///
/// Dispatches based on filename. Returns no findings for unrecognized files.
/// The envelope around these findings is `analyze_manifest`'s to seal; a
/// manifest names no callables, so nothing here asks a parser anything.
pub(crate) fn analyze(path: &Path, source: &str) -> Box<[CapabilityFinding]> {
    let file: Arc<str> = path.to_string_lossy().into();
    let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

    match filename {
        "package.json" => analyze_package_json(&file, source),
        "setup.py" => analyze_setup_py(&file, source),
        "pyproject.toml" => analyze_pyproject_toml(&file, source),
        "Makefile" | "makefile" | "GNUmakefile" => {
            analyze_hook_entrypoint(&file, source, Recipes::Make)
        }
        "justfile" | "Justfile" => analyze_hook_entrypoint(&file, source, Recipes::Just),
        _ if path.extension().and_then(|e| e.to_str()) == Some("go") => {
            analyze_go_generate(&file, source)
        }
        _ => Box::new([]),
    }
}

/// Detect npm install hooks in package.json.
///
/// Looks for `"preinstall"`, `"install"`, or `"postinstall"` keys within a
/// `"scripts"` object. Uses lightweight text scanning — no JSON parser needed
/// for this level of detection. A hook belongs to a JavaScript package, so its
/// findings carry `Language::JavaScript`.
fn analyze_package_json(file: &Arc<str>, source: &str) -> Box<[CapabilityFinding]> {
    let mut findings = Vec::new();

    // Find the scripts block by locating `"scripts"` key.
    let scripts_pos = match source.find("\"scripts\"") {
        Some(p) => p,
        None => return Box::new([]),
    };

    // Pre-compute quoted hook names to avoid per-line allocations.
    let quoted_hooks: Box<[Box<str>]> = NPM_INSTALL_HOOKS
        .iter()
        .map(|h| format!("\"{h}\"").into_boxed_str())
        .collect();

    let base_line = line_number_at(source, scripts_pos);
    let search_region = &source[scripts_pos..];

    for (line_offset, line) in search_region.lines().enumerate() {
        quoted_hooks
            .iter()
            .enumerate()
            .filter(|(_, quoted_hook)| line.contains(quoted_hook.as_ref()))
            .for_each(|(idx, _)| {
                findings.push(CapabilityFinding {
                    capability: Capability::ProcessExec,
                    location: SourceLocation {
                        file: Arc::clone(file),
                        line: base_line + line_offset,
                        column: 1,
                    },
                    evidence: Arc::from(NPM_INSTALL_HOOKS[idx]),
                    origin: Some(FindingOrigin::ManifestHook),
                    language: Some(Language::JavaScript),
                    execution_context: Some(ExecutionContext::InstallHook),
                    reachable: None,
                });
            });
    }

    findings.into_boxed_slice()
}

/// The `setup()` argument that names custom build commands. Only a package
/// build takes it, so a `setup.py` that states it is a build script.
const SETUP_HOOK: &str = "cmdclass";

/// Whether a line of a `setup.py` names custom build commands.
pub(crate) fn names_setup_hook(line: &str) -> bool {
    line.contains(SETUP_HOOK)
}

/// Detect build hooks in `setup.py` (cmdclass, custom commands).
fn analyze_setup_py(file: &Arc<str>, source: &str) -> Box<[CapabilityFinding]> {
    let mut findings = Vec::new();

    for (line_num, line) in source.lines().enumerate() {
        if names_setup_hook(line) {
            findings.push(CapabilityFinding {
                capability: Capability::ProcessExec,
                location: SourceLocation {
                    file: Arc::clone(file),
                    line: line_num + 1,
                    column: 1,
                },
                evidence: Arc::from(SETUP_HOOK),
                origin: Some(FindingOrigin::ManifestHook),
                language: Some(Language::Python),
                execution_context: Some(ExecutionContext::BuildHook),
                reachable: None,
            });
        }
    }

    findings.into_boxed_slice()
}

/// Detect custom build backends in `pyproject.toml`.
///
/// Flags `build-backend` when paired with `backend-path` (indicating a local
/// custom backend, not a standard one like setuptools or flit).
fn analyze_pyproject_toml(file: &Arc<str>, source: &str) -> Box<[CapabilityFinding]> {
    let has_backend_path = source.lines().any(|l| l.trim().starts_with("backend-path"));
    if !has_backend_path {
        return Box::new([]);
    }

    let mut findings = Vec::new();
    for (line_num, line) in source.lines().enumerate() {
        if line.trim().starts_with("build-backend") {
            findings.push(CapabilityFinding {
                capability: Capability::ProcessExec,
                location: SourceLocation {
                    file: Arc::clone(file),
                    line: line_num + 1,
                    column: 1,
                },
                evidence: Arc::from("custom build-backend with backend-path"),
                origin: Some(FindingOrigin::ManifestHook),
                language: Some(Language::Python),
                execution_context: Some(ExecutionContext::BuildHook),
                reachable: None,
            });
        }
    }

    findings.into_boxed_slice()
}

/// Detect `//go:generate` directives in Go source files.
fn analyze_go_generate(file: &Arc<str>, source: &str) -> Box<[CapabilityFinding]> {
    let mut findings = Vec::new();

    for (line_num, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//go:generate ") {
            findings.push(CapabilityFinding {
                capability: Capability::ProcessExec,
                location: SourceLocation {
                    file: Arc::clone(file),
                    line: line_num + 1,
                    column: 1,
                },
                evidence: Arc::from(trimmed),
                origin: Some(FindingOrigin::ManifestHook),
                language: Some(Language::Go),
                execution_context: Some(ExecutionContext::Generator),
                reachable: None,
            });
        }
    }

    findings.into_boxed_slice()
}

/// What `make` and `just` read before a recipe's command: quiet, ignore
/// errors, and run even under `-n`.
const RECIPE_PREFIXES: [char; 3] = ['@', '-', '+'];

/// The tool that runs a file's recipes, which decides what a recipe's text
/// means before its shell reads it.
#[derive(Clone, Copy)]
enum Recipes {
    /// `make` expands `$(…)` and `${…}` itself, so `$(eval …)` is make's own
    /// function and runs no shell.
    Make,
    /// `just` hands `$(…)` to the shell as a command substitution.
    Just,
}

impl Recipes {
    /// The recipe line as its shell reads it, at the same columns: the tool's
    /// own `@`, `-`, and `+` before the command are blanked, and so is make's
    /// own `eval`, so that no shell pattern matches it. A command inside that
    /// `eval` still reports.
    fn shell_text(self, line: &str) -> Cow<'_, str> {
        let command = line.trim_start_matches(RECIPE_PREFIXES);
        let prefix = line.len() - command.len();
        let make_eval = matches!(self, Self::Make)
            && (command.contains("$(eval") || command.contains("${eval"));
        match (prefix, make_eval) {
            (0, false) => Cow::Borrowed(line),
            (_, false) => Cow::Owned(format!("{}{command}", " ".repeat(prefix))),
            (_, true) => Cow::Owned(format!(
                "{}{}",
                " ".repeat(prefix),
                command
                    .replace("$(eval", "$(    ")
                    .replace("${eval", "${    ")
            )),
        }
    }
}

/// Analyze a Makefile or justfile as a hook entrypoint.
///
/// Scans recipe lines (indented with tab or spaces) for known command patterns.
/// Every recipe runs when the project builds.
fn analyze_hook_entrypoint(
    file: &Arc<str>,
    source: &str,
    recipes: Recipes,
) -> Box<[CapabilityFinding]> {
    let context = ExecutionContext::BuildHook;
    let mut findings = Vec::new();

    for (line_num, line) in source.lines().enumerate() {
        // Recipe lines in Makefiles start with tab; justfiles use spaces.
        let is_recipe_line =
            line.starts_with('\t') || (line.starts_with("    ") && !line.trim().ends_with(':'));

        if !is_recipe_line {
            continue;
        }

        let shell = recipes.shell_text(line.trim());
        let trimmed = shell.as_ref();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let findings_before = findings.len();
        detect_commands_with_patterns(
            file,
            trimmed,
            line_num,
            NETWORK_COMMAND_PATTERNS,
            Some(context),
            &mut findings,
        );
        detect_commands_with_patterns(
            file,
            trimmed,
            line_num,
            PROCESS_EXEC_COMMAND_PATTERNS,
            Some(context),
            &mut findings,
        );
        detect_manifest_process_exec_commands(file, trimmed, line_num, context, &mut findings);
        detect_commands_with_patterns(
            file,
            trimmed,
            line_num,
            DYNAMIC_CODE_COMMAND_PATTERNS,
            Some(context),
            &mut findings,
        );
        detect_recipe_runtime_code(file, trimmed, line_num, context, &mut findings);

        for finding in &mut findings[findings_before..] {
            finding.origin = Some(FindingOrigin::ManifestHook);
        }
    }

    findings.into_boxed_slice()
}

fn detect_manifest_process_exec_commands(
    file: &Arc<str>,
    line: &str,
    line_num: usize,
    context: ExecutionContext,
    findings: &mut Vec<CapabilityFinding>,
) {
    detect_commands_with_patterns(
        file,
        line,
        line_num,
        HOOK_SHELL_COMMAND_PATTERNS,
        Some(context),
        findings,
    );
}

/// Compute 1-based line number for a byte offset in source.
fn line_number_at(source: &str, byte_offset: usize) -> usize {
    source[..byte_offset].matches('\n').count() + 1
}
