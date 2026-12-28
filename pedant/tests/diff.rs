use std::io::Write;
use std::sync::Arc;

use pedant_types::{
    AnalysisTier, AttestationContent, CapabilityDiff, CapabilityFinding, CapabilityProfile,
    SourceLocation,
};
use tempfile::NamedTempFile;

#[path = "package_support/process_guard.rs"]
mod process_guard;

#[path = "package_support/pedant_run.rs"]
mod pedant_run;

#[path = "package_support/subcommand.rs"]
mod subcommand;

fn write_json_file(value: &impl serde::Serialize) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("failed to create temp file");
    serde_json::to_writer(&mut f, value).expect("failed to write json");
    f
}

fn make_profile(findings: Vec<CapabilityFinding>) -> CapabilityProfile {
    CapabilityProfile {
        findings: findings.into_boxed_slice(),
    }
}

fn make_attestation(profile: CapabilityProfile) -> AttestationContent {
    AttestationContent {
        spec_version: Box::from("0.1.0"),
        source_hash: Box::from("deadbeef"),
        crate_name: Box::from("test"),
        crate_version: Box::from("0.0.1"),
        analysis_tier: AnalysisTier::Syntactic,
        timestamp: 0,
        analysis_completeness: None,
        rust_version: None,
        profile,
    }
}

fn net_finding() -> CapabilityFinding {
    CapabilityFinding {
        capability: pedant_types::Capability::Network,
        location: SourceLocation {
            file: Arc::from("lib.rs"),
            line: 1,
            column: 0,
        },
        evidence: Arc::from("use std::net::TcpStream"),
        origin: None,
        language: None,
        execution_context: None,
        reachable: None,
    }
}

fn fs_finding() -> CapabilityFinding {
    CapabilityFinding {
        capability: pedant_types::Capability::FileRead,
        location: SourceLocation {
            file: Arc::from("lib.rs"),
            line: 1,
            column: 0,
        },
        evidence: Arc::from("use std::fs::read"),
        origin: None,
        language: None,
        execution_context: None,
        reachable: None,
    }
}

#[test]
fn identical_profiles_exit_0() {
    let profile = make_profile(vec![net_finding()]);
    let old = write_json_file(&profile);
    let new = write_json_file(&profile);

    let output = subcommand::run_subcommand(
        "diff",
        &[old.path().to_str().unwrap(), new.path().to_str().unwrap()],
        None,
    );

    assert_eq!(output.code(), Some(0));

    let diff: CapabilityDiff = serde_json::from_str(&output.stdout).unwrap();
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.new_capabilities.is_empty());
    assert!(diff.dropped_capabilities.is_empty());
}

#[test]
fn different_profiles_exit_1() {
    let old = write_json_file(&make_profile(vec![net_finding()]));
    let new = write_json_file(&make_profile(vec![fs_finding()]));

    let output = subcommand::run_subcommand(
        "diff",
        &[old.path().to_str().unwrap(), new.path().to_str().unwrap()],
        None,
    );

    assert_eq!(output.code(), Some(1));

    let diff: CapabilityDiff = serde_json::from_str(&output.stdout).unwrap();
    assert!(!diff.added.is_empty());
    assert!(!diff.removed.is_empty());
    assert!(!diff.new_capabilities.is_empty());
    assert!(!diff.dropped_capabilities.is_empty());
}

#[test]
fn attestation_format_input() {
    let old_att = make_attestation(make_profile(vec![net_finding()]));
    let new_att = make_attestation(make_profile(vec![fs_finding()]));
    let old = write_json_file(&old_att);
    let new = write_json_file(&new_att);

    let output = subcommand::run_subcommand(
        "diff",
        &[old.path().to_str().unwrap(), new.path().to_str().unwrap()],
        None,
    );

    assert_eq!(output.code(), Some(1));

    let diff: CapabilityDiff = serde_json::from_str(&output.stdout).unwrap();
    assert!(!diff.added.is_empty());
}

#[test]
fn mixed_attestation_and_bare_profile() {
    let old_att = make_attestation(make_profile(vec![net_finding()]));
    let new_profile = make_profile(vec![fs_finding()]);
    let old = write_json_file(&old_att);
    let new = write_json_file(&new_profile);

    let output = subcommand::run_subcommand(
        "diff",
        &[old.path().to_str().unwrap(), new.path().to_str().unwrap()],
        None,
    );

    assert_eq!(output.code(), Some(1));

    let diff: CapabilityDiff = serde_json::from_str(&output.stdout).unwrap();
    assert!(!diff.added.is_empty());
    assert!(!diff.removed.is_empty());
}

#[test]
fn missing_file_exit_2() {
    let existing = write_json_file(&make_profile(vec![]));
    let missing_path = "/nonexistent/file.json";

    let output = subcommand::run_subcommand(
        "diff",
        &[existing.path().to_str().unwrap(), missing_path],
        None,
    );

    assert_eq!(output.code(), Some(2));
    let stderr = output.stderr.to_string();
    assert!(stderr.contains("failed to read diff input"));
    assert!(stderr.contains(missing_path));
}

#[test]
fn invalid_json_exit_2() {
    let mut bad = NamedTempFile::new().unwrap();
    bad.write_all(b"not json at all").unwrap();
    let good = write_json_file(&make_profile(vec![]));
    let bad_path = bad.path().to_str().unwrap().to_owned();

    let output =
        subcommand::run_subcommand("diff", &[good.path().to_str().unwrap(), &bad_path], None);

    assert_eq!(output.code(), Some(2));
    let stderr = output.stderr.to_string();
    assert!(stderr.contains("failed to parse diff input"));
    assert!(stderr.contains(&bad_path));
}

#[test]
fn malformed_attestation_reports_attestation_parse_error() {
    let mut bad = NamedTempFile::new().unwrap();
    bad.write_all(
        br#"{
  "spec_version": "0.1.0",
  "crate_name": "test",
  "crate_version": "0.0.1",
  "analysis_tier": "syntactic",
  "timestamp": 0,
  "profile": { "findings": [] }
}"#,
    )
    .unwrap();
    let good = write_json_file(&make_profile(vec![]));
    let bad_path = bad.path().to_str().unwrap().to_owned();

    let output =
        subcommand::run_subcommand("diff", &[good.path().to_str().unwrap(), &bad_path], None);

    assert_eq!(output.code(), Some(2));
    let stderr = output.stderr.to_string();
    assert!(stderr.contains("failed to parse diff input"));
    assert!(stderr.contains("source_hash"), "stderr was: {stderr}");
}

#[test]
fn no_args_after_diff_flag() {
    let output = subcommand::run_subcommand("diff", &[], None);
    assert!(!output.success());
}

#[test]
fn endpoint_only_diff_exits_one_for_evidence_without_a_new_kind() {
    let mut literal = net_finding();
    literal.origin = Some(pedant_types::FindingOrigin::StringLiteral);
    literal.evidence = Arc::from("https://example.org");
    let old = write_json_file(&CapabilityProfile::default());
    let new = write_json_file(&make_profile(vec![literal.clone()]));
    let output = subcommand::run_subcommand(
        "diff",
        &[old.path().to_str().unwrap(), new.path().to_str().unwrap()],
        None,
    );
    assert_eq!(output.code(), Some(1));
    let diff: CapabilityDiff = serde_json::from_str(&output.stdout).unwrap();
    assert_eq!(&*diff.added, &[literal]);
    assert!(diff.new_capabilities.is_empty());
}
