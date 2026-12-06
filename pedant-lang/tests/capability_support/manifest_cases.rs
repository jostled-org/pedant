//! What a manifest declares, and the execution context its hooks carry.
//!
//! A manifest hook runs at install or build time rather than at runtime, so the
//! context is the claim these cases make alongside the capability itself.

use std::path::Path;

use pedant_lang::analyze_manifest;
use pedant_types::{Capability, ExecutionContext, Language, SymbolAttributionStatus};

use crate::language_probe::capabilities;

/// The `package.json` whose one script is a recognized install hook.
const PACKAGE_JSON_POSTINSTALL: &str = r#"{"scripts": {"postinstall": "node setup.js"}}"#;

/// The Makefile recipe that fetches an installer and pipes it to a shell.
const MAKEFILE_CURL_INSTALL: &str = "install:\n\tcurl -sL https://example.com/setup.sh | sh";

/// 4.T10 (Invariant 11): a manifest states hooks, not callables, so every
/// manifest owner reports `NotApplicable` beside its current flat findings and
/// claims no symbol.
///
/// The three owners are the recognized hook format, the recipe format, and a
/// manifest this crate recognizes no hooks in at all: an unrecognized name
/// answers with no findings, and that is still not a callable claim.
#[test]
fn manifest_analysis_reports_not_applicable() {
    for (path, source, expected) in [
        (
            "package.json",
            PACKAGE_JSON_POSTINSTALL,
            &[Capability::ProcessExec][..],
        ),
        (
            "Makefile",
            MAKEFILE_CURL_INSTALL,
            &[Capability::Network, Capability::ProcessExec][..],
        ),
        ("Cargo.toml", "[package]\nname = \"pedant\"\n", &[][..]),
    ] {
        let analysis = analyze_manifest(Path::new(path), source);
        assert_eq!(
            analysis.symbol_attribution,
            SymbolAttributionStatus::NotApplicable,
            "{path} has no source-callable model"
        );
        assert!(
            analysis.symbols.is_empty(),
            "{path} claims no symbol, got {:?}",
            analysis.symbols
        );

        let found = capabilities(&analysis.into_profile().findings);
        assert_eq!(
            &*found, expected,
            "{path} must keep exactly its current capabilities"
        );
    }
}

// 4.T8
#[test]
fn package_json_postinstall_hook() {
    let profile =
        analyze_manifest(Path::new("package.json"), PACKAGE_JSON_POSTINSTALL).into_profile();
    assert!(
        !profile.findings.is_empty(),
        "postinstall hook should produce findings"
    );
    let finding = &profile.findings[0];
    assert_eq!(finding.capability, Capability::ProcessExec);
    assert_eq!(
        finding.execution_context,
        Some(ExecutionContext::InstallHook)
    );
}

// 4.T9
#[test]
fn package_json_no_hooks_clean() {
    let source = r#"{"scripts": {"start": "node index.js", "test": "jest"}}"#;
    let profile = analyze_manifest(Path::new("package.json"), source).into_profile();
    assert!(
        profile.findings.is_empty(),
        "non-hook scripts should produce no findings, got: {:?}",
        profile.findings
    );
}

// 4.T10
#[test]
fn setup_py_cmdclass_hook() {
    let source = "from setuptools import setup\nsetup(name='foo', cmdclass={'build': MyBuild})";
    let profile = analyze_manifest(Path::new("setup.py"), source).into_profile();
    assert!(
        !profile.findings.is_empty(),
        "cmdclass should produce findings"
    );
    let finding = &profile.findings[0];
    assert_eq!(finding.capability, Capability::ProcessExec);
    assert_eq!(finding.execution_context, Some(ExecutionContext::BuildHook));
}

// 4.T11
#[test]
fn pyproject_build_backend_hook() {
    let source = "[build-system]\nbuild-backend = \"custom_backend\"\nbackend-path = [\".\"]";
    let profile = analyze_manifest(Path::new("pyproject.toml"), source).into_profile();
    assert!(
        !profile.findings.is_empty(),
        "custom build backend should produce findings"
    );
    let finding = &profile.findings[0];
    assert_eq!(finding.capability, Capability::ProcessExec);
    assert_eq!(finding.execution_context, Some(ExecutionContext::BuildHook));
}

// 4.T12
#[test]
fn go_generate_directive() {
    let source = "package main\n//go:generate stringer -type=Foo\nfunc main() {}";
    let profile = analyze_manifest(Path::new("main.go"), source).into_profile();
    assert!(
        !profile.findings.is_empty(),
        "go:generate should produce findings"
    );
    let finding = &profile.findings[0];
    assert_eq!(finding.capability, Capability::ProcessExec);
    assert_eq!(finding.execution_context, Some(ExecutionContext::Generator));
}

#[test]
fn manifest_hook_detects_shared_exec_commands() {
    let source = "install:\n\teval \"$(node setup.js)\"";
    let profile = analyze_manifest(Path::new("Makefile"), source).into_profile();
    let caps = capabilities(&profile.findings);

    assert!(
        caps.contains(&Capability::ProcessExec),
        "Makefile eval/node commands should detect ProcessExec, got: {caps:?}"
    );
}

// 4.T13
#[test]
fn makefile_hook_entrypoint() {
    let profile = analyze_manifest(Path::new("Makefile"), MAKEFILE_CURL_INSTALL).into_profile();
    assert!(
        !profile.findings.is_empty(),
        "Makefile with curl should produce findings"
    );
    let finding = profile
        .findings
        .iter()
        .find(|f| f.capability == Capability::Network)
        .expect("should have Network finding");
    assert_eq!(finding.execution_context, Some(ExecutionContext::BuildHook));
}

// 4.T14
#[test]
fn justfile_hook_entrypoint() {
    let source = "setup:\n    wget https://example.com/install.sh\n    bash -c './install.sh'";
    let profile = analyze_manifest(Path::new("justfile"), source).into_profile();
    let caps = capabilities(&profile.findings);
    assert!(
        caps.contains(&Capability::Network),
        "justfile with wget should detect Network, got: {caps:?}"
    );
    assert!(
        caps.contains(&Capability::ProcessExec),
        "justfile with bash -c should detect ProcessExec, got: {caps:?}"
    );
    for finding in profile.findings.iter() {
        assert_eq!(
            finding.execution_context,
            Some(ExecutionContext::BuildHook),
            "all justfile findings should have BuildHook context"
        );
    }
}

/// Every hook finding states the language its hook is written in, so no
/// consumer has to infer it from the file name, and no hook shares a group
/// with Rust findings, which carry no language.
///
/// An npm install hook is a JavaScript package's script; the other manifest
/// formats state their own language. One row per recognized hook format.
#[test]
fn manifest_hook_findings_carry_their_language() {
    let cases = [
        (
            "package.json",
            PACKAGE_JSON_POSTINSTALL,
            Language::JavaScript,
        ),
        (
            "setup.py",
            "setup(name='foo', cmdclass={'build': MyBuild})",
            Language::Python,
        ),
        (
            "pyproject.toml",
            "[build-system]\nbuild-backend = \"custom\"\nbackend-path = [\".\"]",
            Language::Python,
        ),
        ("Makefile", MAKEFILE_CURL_INSTALL, Language::Bash),
        (
            "justfile",
            "setup:\n    wget https://example.com/x.sh",
            Language::Bash,
        ),
        (
            "main.go",
            "package main\n//go:generate stringer -type=Foo\n",
            Language::Go,
        ),
    ];
    for (path, source, expected) in cases {
        let findings = analyze_manifest(Path::new(path), source)
            .into_profile()
            .findings;
        assert!(
            !findings.is_empty(),
            "{path} must report a hook finding for this case to judge"
        );
        let languages: Box<[Option<Language>]> =
            findings.iter().map(|finding| finding.language).collect();
        assert!(
            languages.iter().all(|&language| language == Some(expected)),
            "every {path} hook finding must carry {expected:?}, got {languages:?}"
        );
    }
}
