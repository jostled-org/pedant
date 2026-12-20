use std::path::PathBuf;

mod common;

#[path = "package_support/process_guard.rs"]
mod process_guard;

#[path = "package_support/pedant_run.rs"]
mod pedant_run;

#[path = "package_support/subcommand.rs"]
mod subcommand;

include!("integration_support/workspace_discovery.rs");

/// `pedant check` over JavaScript and TypeScript files.
#[path = "integration_support/script_check.rs"]
mod script_check;

/// `pedant capabilities` and `pedant gate` on Kotlin sources and Gradle
/// Kotlin scripts.
#[path = "integration_support/kotlin_check.rs"]
mod kotlin_check;

/// Go, Python, and Bash style, with their exit codes and stderr.
#[path = "integration_support/language_check.rs"]
mod language_check;

/// Scripts named by their shebang, and `setup.py`.
#[path = "integration_support/script_files.rs"]
mod script_files;

/// Rust data flows exist only at the semantic tier, so the whole module is
/// selected with it.
#[cfg(feature = "semantic")]
#[path = "integration_support/gate_flows.rs"]
mod gate_flows;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Collect all `.rs` files under a directory, recursively.
fn collect_rs_files(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return files,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match path.is_dir() {
            true => files.extend(collect_rs_files(&path)),
            false if path.extension().is_some_and(|e| e == "rs") => files.push(path),
            false => {}
        }
    }
    files
}

#[test]
fn test_self_analysis_gate_clean() {
    // Locate workspace root from pedant crate manifest dir
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("pedant crate should be in workspace")
        .to_path_buf();

    let src_dirs = [
        workspace_root.join("pedant-core/src"),
        workspace_root.join("pedant-types/src"),
        workspace_root.join("pedant/src"),
    ];

    let mut args: Vec<String> = Vec::new();
    for dir in &src_dirs {
        for file in collect_rs_files(dir) {
            args.push(file.to_string_lossy().into_owned());
        }
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = subcommand::run_subcommand("gate", &arg_refs, None);

    let stdout = output.stdout.to_string();
    let stderr = output.stderr.to_string();

    // No deny-level verdicts should fire on pedant's own source.
    // Warn/info verdicts (like key-material-network) are acceptable.
    assert!(
        !stdout.contains("deny"),
        "expected no deny-level gate verdicts on self-analysis, stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn test_let_underscore_result_in_list_checks() {
    let output = subcommand::run_subcommand("list-checks", &[], None);
    let stdout = output.stdout.to_string();

    assert!(output.success());
    assert!(
        stdout.contains("let-underscore-result"),
        "expected --list-checks to include let-underscore-result, got:\n{stdout}"
    );
}

#[test]
fn test_let_underscore_result_explain() {
    let output = subcommand::run_subcommand("explain", &["let-underscore-result"], None);
    let stdout = output.stdout.to_string();

    assert!(output.success());
    assert!(
        stdout.contains("Result"),
        "expected --explain output to mention Result, got:\n{stdout}"
    );
    assert!(
        stdout.contains("Silently discarding"),
        "expected --explain output to contain the problem description, got:\n{stdout}"
    );
}

#[test]
fn test_build_script_discovery_failure_returns_error() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"broken-build-discovery\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn analyze_me() {}\n").unwrap();

    let lib_path = root.join("src/lib.rs");
    let output = subcommand::run_subcommand("check", &[lib_path.to_str().unwrap()], None);
    let stderr = output.stderr.to_string();

    assert_eq!(
        output.code(),
        Some(2),
        "expected build script discovery failure to return exit 2, stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("build script discovery"),
        "expected build script discovery error in stderr, got:\n{stderr}"
    );
}

#[test]
fn test_large_source_file_warn_tier_does_not_fail_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.rs");
    let source: String = (0..15)
        .map(|i| format!("const N{i}: usize = {i};\n"))
        .collect();
    std::fs::write(&path, source).unwrap();

    // 15 lines: above the warn ceiling (10), below the denial ceiling (100).
    let output = subcommand::run_subcommand(
        "check",
        &[
            "--warn-source-file-lines",
            "10",
            "--max-source-file-lines",
            "100",
            path.to_str().unwrap(),
        ],
        None,
    );
    let stdout = output.stdout.to_string();

    assert!(
        output.success(),
        "warn-tier finding must not fail the run; exit={:?}",
        output.code()
    );
    assert!(
        stdout.contains("large-source-file"),
        "expected the warning to be reported, got:\n{stdout}"
    );
}

#[test]
fn test_large_source_file_deny_tier_fails_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.rs");
    let source: String = (0..15)
        .map(|i| format!("const N{i}: usize = {i};\n"))
        .collect();
    std::fs::write(&path, source).unwrap();

    // 15 lines exceeds the denial ceiling of 10.
    let output = subcommand::run_subcommand(
        "check",
        &["--max-source-file-lines", "10", path.to_str().unwrap()],
        None,
    );

    assert_eq!(
        output.code(),
        Some(1),
        "denial-tier finding must fail the run"
    );
}

#[test]
fn test_conflicting_module_root_project_check_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src/widgets")).unwrap();
    std::fs::write(root.join("src/widgets.rs"), "pub fn a() {}\n").unwrap();
    std::fs::write(root.join("src/widgets/mod.rs"), "pub fn b() {}\n").unwrap();

    let sibling = root.join("src/widgets.rs");
    let output = subcommand::run_subcommand(
        "check",
        &["--no-conflicting-module-root", sibling.to_str().unwrap()],
        None,
    );
    assert!(output.success(), "disabled: no conflict finding expected");

    // Enabling the project check via config surfaces the conflict.
    let cfg = root.join(".pedant.toml");
    std::fs::write(&cfg, "check_conflicting_module_root = true\n").unwrap();
    let output = subcommand::run_subcommand(
        "check",
        &["-c", cfg.to_str().unwrap(), sibling.to_str().unwrap()],
        None,
    );
    let stdout = output.stdout.to_string();
    assert_eq!(output.code(), Some(1));
    assert!(stdout.contains("conflicting-module-root"), "got:\n{stdout}");
}

// --- Multi-language CLI tests ---

/// 5.T1: Running pedant --capabilities on a Python file produces findings with language metadata.
#[test]
fn test_cli_python_capabilities() {
    let fixture = fixtures_dir().join("network_subprocess.py");
    let output = subcommand::run_subcommand("capabilities", &[fixture.to_str().unwrap()], None);

    let stdout = output.stdout.to_string();
    let stderr = output.stderr.to_string();
    assert!(
        output.success(),
        "expected exit 0, stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // 4.T13 (Invariants 13 and 14): the CLI takes the flat projection from each
    // language analysis, so its published JSON keeps its exact current shape.
    // Symbol evidence is a library projection, not an operator surface. The
    // document is parsed once and the profile is derived from it, so both
    // claims read the same bytes.
    let document: serde_json::Value =
        serde_json::from_str(&stdout).expect("the payload is one capability profile object");
    let fields: Vec<&str> = document
        .as_object()
        .expect("the payload is an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        ["findings"],
        "the capability payload states exactly its current fields: {stdout}"
    );
    common::assert_no_symbol_fields(&stdout, "the capability payload");

    let profile: pedant_types::CapabilityProfile =
        serde_json::from_value(document).expect("should parse capabilities JSON");
    let has_network = profile
        .findings
        .iter()
        .any(|f| f.capability == pedant_types::Capability::Network);
    let has_process = profile
        .findings
        .iter()
        .any(|f| f.capability == pedant_types::Capability::ProcessExec);
    let all_python = profile
        .findings
        .iter()
        .all(|f| f.language == Some(pedant_types::Language::Python));

    assert!(has_network, "expected Network finding, got:\n{stdout}");
    assert!(has_process, "expected ProcessExec finding, got:\n{stdout}");
    assert!(
        all_python,
        "expected all findings to have language python, got:\n{stdout}"
    );
}

/// 5.T5: Running pedant --capabilities on an unknown extension produces no error and no findings.
#[test]
fn test_cli_unknown_extension_skipped() {
    let fixture = fixtures_dir().join("clean.xyz");
    let output = subcommand::run_subcommand("capabilities", &[fixture.to_str().unwrap()], None);

    let stdout = output.stdout.to_string();
    let stderr = output.stderr.to_string();
    assert!(
        output.success(),
        "expected exit 0, stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let profile: pedant_types::CapabilityProfile =
        serde_json::from_str(&stdout).expect("should parse capabilities JSON");
    assert!(
        profile.findings.is_empty(),
        "expected no findings for unknown extension, got:\n{stdout}"
    );
}

/// 5.T6: Running pedant --capabilities on a package.json with postinstall hook produces findings.
#[test]
fn test_cli_package_json_install_hook() {
    let fixture = fixtures_dir().join("npm_project/package.json");
    let output = subcommand::run_subcommand("capabilities", &[fixture.to_str().unwrap()], None);

    let stdout = output.stdout.to_string();
    let stderr = output.stderr.to_string();
    assert!(
        output.success(),
        "expected exit 0, stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let profile: pedant_types::CapabilityProfile =
        serde_json::from_str(&stdout).expect("should parse capabilities JSON");
    let has_install_hook = profile.findings.iter().any(|f| {
        f.execution_context == Some(pedant_types::ExecutionContext::InstallHook)
            && f.capability == pedant_types::Capability::ProcessExec
    });
    assert!(
        has_install_hook,
        "expected ProcessExec finding with InstallHook context, got:\n{stdout}"
    );
}

/// 5.T7: Running pedant --capabilities on a Makefile produces findings with BuildHook context.
#[test]
fn test_cli_makefile_hook_entrypoint() {
    let fixture = fixtures_dir().join("makefile_project/Makefile");
    let output = subcommand::run_subcommand("capabilities", &[fixture.to_str().unwrap()], None);

    let stdout = output.stdout.to_string();
    let stderr = output.stderr.to_string();
    assert!(
        output.success(),
        "expected exit 0, stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let profile: pedant_types::CapabilityProfile =
        serde_json::from_str(&stdout).expect("should parse capabilities JSON");
    let has_build_hook = profile
        .findings
        .iter()
        .any(|f| f.execution_context == Some(pedant_types::ExecutionContext::BuildHook));
    assert!(
        has_build_hook,
        "expected findings with BuildHook context, got:\n{stdout}"
    );
}

#[test]
fn test_cli_go_file_runs_source_and_manifest_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("main.go");
    std::fs::write(
        &fixture,
        "package main\nimport \"net/http\"\n//go:generate stringer -type=Foo\nfunc main() {}\n",
    )
    .unwrap();

    let output = subcommand::run_subcommand("capabilities", &[fixture.to_str().unwrap()], None);
    let stdout = output.stdout.to_string();
    let stderr = output.stderr.to_string();
    assert!(
        output.success(),
        "expected exit 0, stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let profile: pedant_types::CapabilityProfile =
        serde_json::from_str(&stdout).expect("should parse capabilities JSON");
    assert!(
        profile
            .findings
            .iter()
            .any(|finding| finding.capability == pedant_types::Capability::Network),
        "expected Go source finding, got:\n{stdout}"
    );
    assert!(
        profile.findings.iter().any(|finding| {
            finding.capability == pedant_types::Capability::ProcessExec
                && finding.execution_context == Some(pedant_types::ExecutionContext::Generator)
        }),
        "expected go:generate manifest finding, got:\n{stdout}"
    );
}
