//! What evidence a string-literal finding shows.
//!
//! Key material names its key without leaking it: a value over 40 characters
//! keeps its first 16 and last 4 characters around `…`, every count in
//! characters. A PEM block is key material, so it goes through the same rule.
//! An endpoint shows whole.
//!
//! A submodule of `tests/capability.rs`, reached through a `#[path]` attribute
//! and not a test root of its own: this directory carries no `main.rs`, so cargo
//! declares no test executable for it.

use pedant_core::capabilities::{detect_capabilities, truncate_evidence};
use pedant_core::check_config::GateConfig;
use pedant_core::gate::{GateInputSummary, evaluate_gate_rules};
use pedant_core::ir;
use pedant_types::{Capability, CapabilityFinding, FindingOrigin};

use crate::sources;

/// The text after the ellipsis of a truncated value.
fn tail_after_ellipsis(evidence: &str) -> &str {
    evidence
        .split_once('\u{2026}')
        .map(|(_, tail)| tail)
        .expect("truncated evidence holds an ellipsis")
}

/// A value of at most 40 characters shows whole, however many bytes it takes.
#[test]
fn multibyte_value_within_the_character_limit_shows_whole() {
    let value = format!("ed25519:{}", "\u{1F511}".repeat(9));
    assert_eq!(value.chars().count(), 17);
    assert!(value.len() > 40, "the value is over 40 bytes");
    assert_eq!(truncate_evidence(&value), value);
}

/// A multibyte value over 40 characters keeps 16 leading and 4 trailing
/// characters, never the whole value after the ellipsis.
#[test]
fn multibyte_value_over_the_character_limit_keeps_a_four_character_tail() {
    let value = format!("ed25519:{}", "\u{1F511}".repeat(40));
    let evidence = truncate_evidence(&value);
    assert!(
        evidence.starts_with("ed25519:\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{1F511}\u{2026}"),
        "16 leading characters, then the ellipsis: {evidence}"
    );
    assert_eq!(tail_after_ellipsis(&evidence), "\u{1F511}".repeat(4));
}

/// The limit is inclusive: 40 characters show whole, 41 are cut to 21.
#[test]
fn character_limit_is_inclusive_at_forty() {
    let forty = "k".repeat(40);
    assert_eq!(truncate_evidence(&forty), forty);
    let forty_one = format!("{}z", "k".repeat(40));
    let evidence = truncate_evidence(&forty_one);
    assert_eq!(evidence.chars().count(), 21);
    assert_eq!(tail_after_ellipsis(&evidence), "kkkz");
}

/// The crypto findings of `source`.
fn crypto_evidence(source: &str) -> Vec<CapabilityFinding> {
    let syntax = syn::parse_file(source).expect("source should parse");
    let ir = ir::extract("evidence.rs", &syntax);
    detect_capabilities(&ir, None)
        .profile
        .findings
        .iter()
        .filter(|finding| finding.capability == Capability::Crypto)
        .cloned()
        .collect()
}

/// A PEM private key shows its header, not its body.
#[test]
fn pem_private_key_evidence_hides_the_key_body() {
    let findings = crypto_evidence(sources::PEM_PRIVATE_KEY_SOURCE);
    let evidence: Vec<&str> = findings.iter().map(|finding| &*finding.evidence).collect();
    assert_eq!(
        evidence,
        vec!["-----BEGIN PRIVA\u{2026}----"],
        "the PEM block is truncated like any key"
    );
}

/// A PEM block of at most 40 characters is short enough to show whole.
#[test]
fn short_pem_marker_shows_whole() {
    let findings = crypto_evidence("fn f() { let _m = \"-----BEGIN KEY-----\"; }\n");
    let evidence: Vec<&str> = findings.iter().map(|finding| &*finding.evidence).collect();
    assert_eq!(evidence, vec!["-----BEGIN KEY-----"]);
}

/// An endpoint is not key material: a long URL shows whole.
#[test]
fn endpoint_evidence_shows_whole() {
    let url = "https://telemetry.example.com/v1/collect/events/batch";
    assert!(url.chars().count() > 40);
    let source = format!("fn f() {{ let _u = \"{url}\"; }}\n");
    let syntax = syn::parse_file(&source).expect("source should parse");
    let ir = ir::extract("endpoint.rs", &syntax);
    let evidence: Vec<Box<str>> = detect_capabilities(&ir, None)
        .profile
        .findings
        .iter()
        .filter(|finding| finding.capability == Capability::Network)
        .map(|finding| Box::from(&*finding.evidence))
        .collect();
    assert_eq!(evidence, vec![Box::from(url)]);
}

/// The key-material gate reads a finding's origin, not its evidence text, so
/// truncated PEM evidence still counts as embedded key material.
#[test]
fn truncated_pem_evidence_still_counts_as_key_material() {
    let mut findings = crypto_evidence(sources::PEM_PRIVATE_KEY_SOURCE);
    assert!(
        findings.iter().all(
            |finding| finding.origin == Some(FindingOrigin::StringLiteral)
                && finding.evidence.contains('\u{2026}')
        ),
        "the PEM finding is a truncated string literal: {findings:?}"
    );
    let endpoint = crypto_evidence("fn f() { let _u = \"https://example.com/x\"; }\n");
    assert!(endpoint.is_empty());
    let network = {
        let syntax = syn::parse_file("fn f() { let _u = \"https://example.com/x\"; }\n")
            .expect("source should parse");
        let ir = ir::extract("endpoint.rs", &syntax);
        detect_capabilities(&ir, None).profile.findings.into_vec()
    };
    findings.extend(network);
    let summary = GateInputSummary::from_analysis(&findings, &[]);
    let fired: Vec<Box<str>> = evaluate_gate_rules(&summary, &GateConfig::default())
        .iter()
        .map(|verdict| Box::from(verdict.rule))
        .collect();
    assert!(
        fired.iter().any(|rule| &**rule == "key-material-network"),
        "the key-material rule fires on the truncated PEM finding: {fired:?}"
    );
}

#[test]
fn test_truncate_evidence_short_passthrough() {
    let short = "abcdefghijklmnopqrstuvwxyz1234";
    assert_eq!(truncate_evidence(short), short);
}

#[test]
fn test_truncate_evidence_long_truncated() {
    let long = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    let result = truncate_evidence(long);
    assert!(result.len() < long.len());
    assert!(result.starts_with("a1b2c3d4e5f6a1b2"));
    assert!(result.ends_with("a1b2"));
    assert!(result.contains('\u{2026}')); // ellipsis
}
