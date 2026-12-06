//! The origin each capability finding records.
//!
//! A submodule of `tests/capability.rs`, reached through a `#[path]`
//! attribute and not a test root of its own.

use pedant_core::capabilities::detect_capabilities;
use pedant_core::ir;
use pedant_types::{Capability, FindingOrigin};

use crate::sources;

#[test]
fn import_finding_has_import_origin() {
    let source = "use std::net::TcpStream;\n";
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("import_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    assert_eq!(analysis.profile.findings.len(), 1);
    assert_eq!(
        analysis.profile.findings[0].origin,
        Some(FindingOrigin::Import),
        "use-path finding should have Import origin"
    );
}

#[test]
fn string_literal_finding_has_string_literal_origin() {
    let source = sources::HTTPS_URL_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("string_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    let net_findings: Box<[_]> = analysis
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Network)
        .collect();
    assert_eq!(net_findings.len(), 1);
    assert_eq!(
        net_findings[0].origin,
        Some(FindingOrigin::StringLiteral),
        "URL string finding should have StringLiteral origin"
    );
}

#[test]
fn key_material_finding_has_string_literal_origin() {
    let source = sources::PEM_PRIVATE_KEY_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("pem_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    assert!(
        analysis
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Crypto)
    );
    assert!(
        analysis
            .profile
            .findings
            .iter()
            .filter(|f| f.capability == Capability::Crypto)
            .all(|f| f.origin == Some(FindingOrigin::StringLiteral)),
        "PEM key material finding should have StringLiteral origin"
    );
}

#[test]
fn attribute_finding_has_attribute_origin() {
    let source = sources::PROC_MACRO_ATTRIBUTE_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("attr_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    let proc_findings: Box<[_]> = analysis
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::ProcMacro)
        .collect();
    assert_eq!(proc_findings.len(), 1);
    assert_eq!(
        proc_findings[0].origin,
        Some(FindingOrigin::Attribute),
        "proc_macro attribute finding should have Attribute origin"
    );
}

#[test]
fn unsafe_block_finding_has_code_site_origin() {
    let source = sources::UNSAFE_BLOCK_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("unsafe_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    let unsafe_findings: Box<[_]> = analysis
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::UnsafeCode)
        .collect();
    assert_eq!(unsafe_findings.len(), 1);
    assert_eq!(
        unsafe_findings[0].origin,
        Some(FindingOrigin::CodeSite),
        "unsafe block finding should have CodeSite origin"
    );
}

#[test]
fn extern_block_finding_has_code_site_origin() {
    let source = sources::EXTERN_BLOCK_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("extern_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    let ffi_findings: Box<[_]> = analysis
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Ffi)
        .collect();
    assert_eq!(ffi_findings.len(), 1);
    assert_eq!(
        ffi_findings[0].origin,
        Some(FindingOrigin::CodeSite),
        "extern block finding should have CodeSite origin"
    );
}

#[test]
fn link_attribute_finding_has_attribute_origin() {
    let source = sources::LINK_ATTRIBUTE_EXTERN_BLOCK_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("link_origin.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    assert!(
        analysis
            .profile
            .findings
            .iter()
            .any(|f| f.origin == Some(FindingOrigin::Attribute)),
        "#[link] finding should have Attribute origin"
    );
}

// --- Self-analysis validation ---

#[test]
fn test_self_analysis_no_false_positives() {
    let source = [
        include_str!("../../../pedant-core/src/capabilities/mod.rs"),
        include_str!("../../../pedant-core/src/capabilities/detection.rs"),
        include_str!("../../../pedant-core/src/capabilities/paths.rs"),
        include_str!("../../../pedant-core/src/capabilities/strings.rs"),
    ]
    .concat();
    let syntax = syn::parse_file(&source).unwrap();
    let ir_data = ir::extract("capabilities.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, None);

    let crypto_findings: Box<[_]> = analysis
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Crypto)
        .collect();

    // The only expected Crypto finding is from the PEM check string "-----BEGIN "
    assert!(
        crypto_findings.len() == 1,
        "expected exactly 1 Crypto finding (PEM check string) from self-analysis, found {}: {:#?}",
        crypto_findings.len(),
        crypto_findings
    );
    assert!(
        crypto_findings[0].evidence.contains("-----BEGIN "),
        "the single Crypto finding should be the PEM check string, got: {}",
        crypto_findings[0].evidence
    );
}
