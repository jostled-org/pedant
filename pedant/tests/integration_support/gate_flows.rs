//! Per-language gate evaluation of Rust data flows, which only the semantic
//! tier produces.

use crate::process_guard::Completed;

/// A Rust source whose only gate input is a dead store: no capability finding,
/// one quality flow.
const DEAD_STORE_ONLY: &str = concat!(
    "fn compute_something() -> i32 {\n    42\n}\n\n",
    "fn compute_other() -> i32 {\n    99\n}\n\n",
    "fn use_value(x: i32) -> i32 {\n    x + 1\n}\n\n",
    "pub fn dead_store() -> i32 {\n",
    "    let mut x = compute_something();\n",
    "    x = compute_other();\n",
    "    use_value(x)\n",
    "}\n",
);

/// Data read from a socket names the program a `Command` runs.
const NETWORK_READ_REACHES_EXEC: &str = concat!(
    "use std::net::TcpStream;\n\n",
    "pub fn exec_from_network() -> std::io::Result<()> {\n",
    "    let payload = std::io::read_to_string(TcpStream::connect(\"127.0.0.1:8080\")?)?;\n",
    "    std::process::Command::new(&payload).status()?;\n",
    "    Ok(())\n",
    "}\n",
);

/// The same socket read and the same `Command`, but the command is a literal:
/// the network data never reaches the process.
const NETWORK_READ_BESIDE_EXEC: &str = concat!(
    "use std::net::TcpStream;\n\n",
    "pub fn exec_beside_network() -> std::io::Result<usize> {\n",
    "    let payload = std::io::read_to_string(TcpStream::connect(\"127.0.0.1:8080\")?)?;\n",
    "    std::process::Command::new(\"true\").status()?;\n",
    "    Ok(payload.len())\n",
    "}\n",
);

/// A one-package workspace whose library is `source`.
fn flow_crate(source: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"flow-only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(root.join("src/lib.rs"), source).unwrap();
    dir
}

/// `pedant gate --semantic --format json` over the crate's library, plus
/// `extra` arguments.
fn semantic_gate(dir: &tempfile::TempDir, extra: &[&str]) -> Completed {
    let lib_path = dir.path().join("src/lib.rs");
    let mut args = vec![lib_path.to_str().unwrap(), "--semantic", "--format", "json"];
    args.extend_from_slice(extra);
    crate::subcommand::run_subcommand("gate", &args, None)
}

/// Per-language evaluation judges Rust data flows even when no capability
/// finding opened the Rust group.
///
/// The `--cross-language` run is the control: it proves the semantic tier
/// found the dead store, so a missing verdict in the default run can only be
/// the grouping dropping the flow.
#[test]
fn test_cli_gate_judges_rust_flows_without_a_capability_finding() {
    let dir = flow_crate(DEAD_STORE_ONLY);

    let merged = semantic_gate(&dir, &["--cross-language"]);
    assert!(
        merged.stdout.contains("\"dead-store\""),
        "the semantic tier must find the dead store, {}",
        merged.transcript()
    );

    let grouped = semantic_gate(&dir, &[]);
    assert!(
        grouped.stdout.contains("\"dead-store\""),
        "per-language evaluation must judge a Rust flow with no capability finding beside it, {}",
        grouped.transcript()
    );
}

/// Network data that names a process is denied as `network-to-exec`, end to
/// end through the CLI.
#[test]
fn test_cli_gate_denies_network_data_reaching_exec() {
    let dir = flow_crate(NETWORK_READ_REACHES_EXEC);
    let run = semantic_gate(&dir, &[]);

    assert!(
        run.stdout.contains("\"network-to-exec\""),
        "a socket read that names the command must fire network-to-exec, {}",
        run.transcript()
    );
    assert_eq!(
        run.code(),
        Some(1),
        "network-to-exec is a deny rule, {}",
        run.transcript()
    );
}

/// Network access beside a process, with no flow between them, is not
/// `network-to-exec`: the rule reads the flow, not the two capabilities.
#[test]
fn test_cli_gate_needs_a_flow_for_network_to_exec() {
    let dir = flow_crate(NETWORK_READ_BESIDE_EXEC);
    let run = semantic_gate(&dir, &[]);

    let tier_reported = run.stdout.contains("\"analysis_tier\"");
    assert!(
        tier_reported && !run.stdout.contains("\"syntactic\""),
        "the semantic tier must have run for the absence to mean anything, {}",
        run.transcript()
    );
    assert!(
        !run.stdout.contains("\"network-to-exec\""),
        "a literal command does not carry network data, {}",
        run.transcript()
    );
}
