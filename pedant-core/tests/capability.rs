#![cfg(feature = "checks")]

/// Rust callable ownership of capability evidence.
///
/// The `#[path]` is required. Default resolution would place the file in
/// `tests/capability/`, which pedant's `conflicting-module-root` rule rejects
/// beside `capability.rs`, and its advice — fold the root into
/// `capability/mod.rs` — does not apply to a cargo test root, since cargo builds
/// a test executable per `tests/*.rs` and would stop building this one. A
/// sibling directory satisfies both: cargo declares no target for it, because it
/// holds no `main.rs`.
#[path = "capability_support/symbol_cases.rs"]
mod symbol_cases;

/// The shape of a hand-written capability expectation and the assertions that
/// hold an analysis to one. Same `#[path]` reason as [`symbol_cases`].
#[path = "capability_support/symbol_expectations.rs"]
mod symbol_expectations;

/// The Rust sources the cases below analyze. Same `#[path]` reason as
/// [`symbol_cases`].
#[path = "capability_support/sources.rs"]
mod sources;

/// One capability path repeated across callables. Same `#[path]` reason as
/// [`symbol_cases`].
#[path = "capability_support/repeated_path_cases.rs"]
mod repeated_path_cases;

/// What evidence a string-literal finding shows: key material truncated by
/// characters, an endpoint whole. Same `#[path]` reason as [`symbol_cases`].
#[path = "capability_support/evidence_cases.rs"]
mod evidence_cases;

/// Key material each string-literal check recognizes, and the near misses it
/// leaves alone. Same `#[path]` reason as [`symbol_cases`].
#[path = "capability_support/key_material_cases.rs"]
mod key_material_cases;

/// The origin each finding records: import, string literal, attribute, or
/// code site. Same `#[path]` reason as [`symbol_cases`].
#[path = "capability_support/origin_cases.rs"]
mod origin_cases;

use pedant_core::capabilities::detect_capabilities;
use pedant_core::ir;
use pedant_core::lint::analyze;
use pedant_types::Capability;

use crate::symbol_expectations::permissive_config;

#[test]
fn test_network_capability_detected() {
    let source = include_str!("fixtures/network_capability.rs");
    let result = analyze("network_capability.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::Network));
}

#[test]
fn test_filesystem_capability_detected() {
    let source = include_str!("fixtures/filesystem_capability.rs");
    let result = analyze(
        "filesystem_capability.rs",
        source,
        &permissive_config(),
        None,
    )
    .unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::FileRead));
}

#[test]
fn test_process_capability_detected() {
    let source = include_str!("fixtures/process_capability.rs");
    let result = analyze("process_capability.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::ProcessExec));
}

#[test]
fn test_env_capability_detected() {
    let source = include_str!("fixtures/env_capability.rs");
    let result = analyze("env_capability.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::EnvAccess));
}

#[test]
fn test_clean_code_no_capabilities() {
    let source = include_str!("fixtures/clean.rs");
    let result = analyze("clean.rs", source, &permissive_config(), None).unwrap();

    assert!(result.capabilities.profile.findings.is_empty());
}

#[test]
fn test_multiple_capabilities_detected() {
    let source = sources::NET_AND_FS_IMPORTS_SOURCE;
    let result = analyze("multi.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::Network));
    assert!(caps.contains(&Capability::FileRead));
}

#[test]
fn test_glob_use_detected() {
    let source = "use std::net::*;\n";
    let result = analyze("glob.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::Network));
}

#[test]
fn test_fs_write_function_detected() {
    let source = sources::FS_WRITE_CALL_SOURCE;
    let result = analyze("fs_write.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::FileWrite));
    assert!(!caps.contains(&Capability::FileRead));
}

#[test]
fn test_third_party_network_crate() {
    let source = "use reqwest::Client;\n";
    let result = analyze("reqwest.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::Network));
}

#[test]
fn test_grouped_use_detected() {
    let source = "use std::process::{Command, Stdio};\n";
    let result = analyze("grouped.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();

    assert!(caps.contains(&Capability::ProcessExec));
}

#[test]
fn test_finding_has_correct_evidence() {
    let source = "use std::net::TcpStream;\n";
    let result = analyze("evidence.rs", source, &permissive_config(), None).unwrap();

    assert_eq!(result.capabilities.profile.findings.len(), 1);
    assert_eq!(
        result.capabilities.profile.findings[0].evidence.as_ref(),
        "std::net::TcpStream"
    );
    assert_eq!(
        result.capabilities.profile.findings[0].capability,
        Capability::Network
    );
}

#[test]
fn test_ffi_capability_extern_block() {
    let source = sources::EXTERN_BLOCK_SOURCE;
    let result = analyze("ffi.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Ffi));
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.evidence.as_ref() == "extern block")
    );
}

#[test]
fn test_ffi_capability_link_attribute() {
    let source = include_str!("fixtures/ffi_capability.rs");
    let result = analyze("ffi_link.rs", source, &permissive_config(), None).unwrap();
    let ffi_finding_count = result
        .capabilities
        .profile
        .findings
        .iter()
        .filter(|f| f.capability == Capability::Ffi)
        .count();
    assert!(ffi_finding_count >= 2);
}

#[test]
fn test_ffi_capability_libc_import() {
    let source = "use libc::getpid;\n";
    let result = analyze("libc.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Ffi));
}

#[test]
fn test_unsafe_block_detected() {
    let source = sources::UNSAFE_BLOCK_SOURCE;
    let result = analyze("unsafe_block.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::UnsafeCode));
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.evidence.as_ref() == "unsafe block")
    );
}

#[test]
fn test_unsafe_fn_detected() {
    let source = sources::UNSAFE_FN_SOURCE;
    let result = analyze("unsafe_fn.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::UnsafeCode));
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.evidence.as_ref() == "unsafe fn")
    );
}

#[test]
fn test_unsafe_impl_detected() {
    let source = sources::UNSAFE_IMPL_SOURCE;
    let result = analyze("unsafe_impl.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::UnsafeCode));
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.evidence.as_ref() == "unsafe impl")
    );
}

#[test]
fn test_hardcoded_url_detected() {
    let source = sources::HTTPS_URL_SOURCE;
    let result = analyze("url.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Network));
}

#[test]
fn test_hardcoded_ip_detected() {
    let source = sources::IPV4_SOCKET_ADDRESS_SOURCE;
    let result = analyze("ip.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Network));
}

#[test]
fn test_ipv6_detected() {
    let source = sources::IPV6_SOCKET_ADDRESS_SOURCE;
    let result = analyze("ipv6.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Network));
}

#[test]
fn test_oid_string_is_not_network() {
    // "2.5.4.10" is an X.500 OID (organizationName). Four dotted decimals, all
    // <=255, so the old heuristic read it as a bare IPv4 with no port.
    let source = sources::X500_OID_SOURCE;
    let result = analyze("oid.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        !caps.contains(&Capability::Network),
        "an OID literal must not be classified as network, got {caps:?}"
    );
}

#[test]
fn test_rust_path_string_is_not_network() {
    // A `::`-separated path has many `::`; valid IPv6 has at most one.
    let source = sources::RUST_PATH_STRING_SOURCE;
    let result = analyze("path.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        !caps.contains(&Capability::Network),
        "a `::`-separated path must not be classified as network, got {caps:?}"
    );
}

#[test]
fn test_version_string_is_not_network() {
    // A dotted version quad is also IPv4-shaped without a port.
    let source = sources::DOTTED_VERSION_SOURCE;
    let result = analyze("ver.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(
        !caps.contains(&Capability::Network),
        "a version literal must not be classified as network, got {caps:?}"
    );
}

#[test]
fn test_short_string_not_flagged() {
    let source = sources::SHORT_STRING_SOURCE;
    let result = analyze("short.rs", source, &permissive_config(), None).unwrap();
    assert!(
        !result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Network)
    );
}

#[test]
fn test_pem_key_material_detected() {
    let source = sources::PEM_PRIVATE_KEY_SOURCE;
    let result = analyze("pem.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Crypto));
}

#[test]
fn test_crypto_crate_import_detected() {
    let source = "use ring::aead;\n";
    let result = analyze("ring.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::Crypto));
}

#[test]
fn test_system_time_detected() {
    let source = "use std::time::SystemTime;\n";
    let result = analyze("systime.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::SystemTime));
}

#[test]
fn test_chrono_detected() {
    let source = "use chrono::Utc;\n";
    let result = analyze("chrono.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::SystemTime));
}

#[test]
fn test_proc_macro_detected() {
    let source = sources::PROC_MACRO_ATTRIBUTE_SOURCE;
    let result = analyze("proc_macro.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::ProcMacro));
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.evidence.as_ref() == "#[proc_macro]")
    );
}

#[test]
fn test_proc_macro_derive_detected() {
    let source = sources::PROC_MACRO_DERIVE_ATTRIBUTE_SOURCE;
    let result = analyze("proc_macro_derive.rs", source, &permissive_config(), None).unwrap();
    let caps = result.capabilities.capabilities();
    assert!(caps.contains(&Capability::ProcMacro));
    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|f| f.evidence.as_ref() == "#[proc_macro_derive]")
    );
}

// --- Build script tagging tests ---

#[test]
fn test_build_script_findings_tagged() {
    let source = sources::BUILD_SCRIPT_COMMAND_SOURCE;
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("build.rs", &syntax);

    let analysis_build =
        detect_capabilities(&ir_data, Some(pedant_types::ExecutionContext::BuildHook));
    assert!(
        analysis_build
            .profile
            .findings
            .iter()
            .all(|f| f.is_build_hook()),
        "all findings should have execution_context=BuildHook"
    );

    let analysis_normal = detect_capabilities(&ir_data, None);
    assert!(
        analysis_normal
            .profile
            .findings
            .iter()
            .all(|f| f.execution_context.is_none()),
        "all findings should have execution_context=None"
    );
}

#[test]
fn test_build_script_network_detection() {
    let source = include_str!("fixtures/build_script_network.rs");
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("build.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, Some(pedant_types::ExecutionContext::BuildHook));

    assert!(
        analysis
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::Network && f.is_build_hook()),
        "should detect Network capability in build script"
    );
}

#[test]
fn test_build_script_process_detection() {
    let source = include_str!("fixtures/build_script_process.rs");
    let syntax = syn::parse_file(source).unwrap();
    let ir_data = ir::extract("build.rs", &syntax);
    let analysis = detect_capabilities(&ir_data, Some(pedant_types::ExecutionContext::BuildHook));

    assert!(
        analysis
            .profile
            .findings
            .iter()
            .any(|f| f.capability == Capability::ProcessExec && f.is_build_hook()),
        "should detect ProcessExec capability in build script"
    );
}

#[test]
fn test_existing_findings_default_false() {
    let source = "use std::net::TcpStream;\n";
    let result = analyze("lib.rs", source, &permissive_config(), None).unwrap();

    assert!(
        result
            .capabilities
            .profile
            .findings
            .iter()
            .all(|f| f.execution_context.is_none()),
        "existing findings should have execution_context=None"
    );
}
