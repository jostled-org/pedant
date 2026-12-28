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

fn path_findings(source: &str) -> Box<[pedant_types::CapabilityFinding]> {
    crate::symbol_expectations::analysis_of("paths.rs", source)
        .profile
        .findings
}

#[test]
fn path_spelling_preserves_operation_and_site() {
    for (imports, call) in [
        ("", "std::fs::write"),
        ("use std::fs;", "fs::write"),
        ("use std::{fs, io};", "fs::write"),
        ("use std::fs::{self as dir};", "dir::write"),
        ("use std::fs as dir; use dir as out;", "out::write"),
        ("use std::fs::File;", "File::create"),
        ("use std::fs::{self, File as F};", "F::create_new"),
        ("use std::fs as io;", "io::create_dir_all"),
        ("use tokio::fs;", "fs::write"),
    ] {
        let findings = path_findings(&format!("{imports}\nfn save() {{ {call}(); }}"));
        assert_eq!(findings.len(), 1, "{call}: {findings:?}");
        let f = &findings[0];
        assert_eq!(f.capability, Capability::FileWrite, "{call}");
        assert_eq!(f.origin, Some(FindingOrigin::CodeSite));
        assert_eq!(f.evidence.as_ref(), call);
        assert_eq!((f.location.line, f.location.column), (2, 13));
    }
}

#[test]
fn imported_function_has_separate_call_evidence_and_respects_shadowing() {
    let findings = path_findings(
        r#"use std::fs::write as save;
fn first() {
    save();
    let save = save();
    save();
    fn inner() { save(); }
}
fn second(save: fn()) { save(); }
fn third() {
    { use other::save; save(); }
    let f = |save: fn()| save();
    match x { Some(save) => save(), _ => save() }
    for save in items { save(); }
    if let Some(save) = x { save(); }
    save();
}"#,
    );
    let lines: Vec<_> = findings.iter().map(|f| f.location.line).collect();
    assert_eq!(lines, [1, 3, 4, 6, 12, 15]);
    assert_eq!(findings[0].origin, Some(FindingOrigin::Import));
    assert!(
        findings[1..]
            .iter()
            .all(|f| f.origin == Some(FindingOrigin::CodeSite) && f.evidence.as_ref() == "save")
    );
}

#[test]
fn imported_modules_are_lexical_and_never_guessed_from_suffixes() {
    let findings = path_findings(
        r#"use std::fs;
mod other { pub fn go() { fs::write(); } }
fn go() {
    { fs::write(); use local::fs; }
    { use std::fs as disk; disk::write(); }
    disk::write();
    fs::write();
    { mod std {} std::fs::write(); ::std::fs::write(); }
    { use b as a; use a as b; a::write(); }
    { use std::fs::*; write(); }
    { #[cfg(a)] use std::fs as x; #[cfg(b)] use other as x; x::write(); }
}"#,
    );
    assert_eq!(
        findings.iter().map(|f| f.location.line).collect::<Vec<_>>(),
        [5, 7, 8]
    );
}

#[test]
fn status_only_is_quiet_while_command_reads_and_env_accessors_remain_visible() {
    let findings = path_findings(
        r#"use std::{process::ExitCode, fs::File, env};
fn main() -> ExitCode {
    File::open("a");
    env::var("X"); env::var_os("X"); env::vars_os(); env::var_os_extra();
    std::env::var_os::unrelated();
    std::process::Command::new("ls").status();
    ExitCode::SUCCESS
}"#,
    );
    assert_eq!(
        findings.iter().map(|f| f.capability).collect::<Vec<_>>(),
        [
            Capability::FileRead,
            Capability::EnvAccess,
            Capability::EnvAccess,
            Capability::EnvAccess,
            Capability::ProcessExec
        ]
    );
}

#[test]
fn reference_sites_take_precedence_over_flat_paths_and_legacy_ir_still_works() {
    let syntax = syn::parse_file("fn run() { std::fs::write(); }").unwrap();
    let mut facts = ir::extract("legacy.rs", &syntax);
    let current = detect_capabilities(&facts, None);
    assert_eq!(current.profile.findings.len(), 1);
    assert_eq!(
        current.profile.findings[0].origin,
        Some(FindingOrigin::CodeSite)
    );
    facts.reference_sites = Box::new([]);
    let legacy = detect_capabilities(&facts, None);
    assert_eq!(legacy.profile.findings.len(), 1);
    assert_eq!(
        legacy.profile.findings[0].origin,
        Some(FindingOrigin::Import)
    );
    assert_eq!(legacy.profile.findings[0].capability, Capability::FileWrite);
}

#[test]
fn aliases_preserve_other_capabilities_and_local_modules_hide_external_names() {
    let findings = path_findings(
        r#"use reqwest as http;
use sha2::Sha256 as Hash;
fn run() {
    http::get();
    Hash::new();
    { mod reqwest {} reqwest::get(); }
    { use tokio::process::Command as Cmd; Cmd::new(); }
    std::process::exit(1);
    std::process::abort();
}"#,
    );
    assert_eq!(
        findings.iter().map(|f| f.capability).collect::<Vec<_>>(),
        [
            Capability::Network,
            Capability::Crypto,
            Capability::Network,
            Capability::Crypto,
            Capability::ProcessExec,
            Capability::ProcessExec,
        ]
    );
}
