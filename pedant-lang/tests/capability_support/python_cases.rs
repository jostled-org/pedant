//! What the Python scanner reports. Most cases hold at the regex tier; the
//! cases that say so run in every configuration and hold in both tiers.

use std::path::Path;

use pedant_lang::analyze_file;
use pedant_types::{Capability, Language};

use crate::language_probe::{findings_for, has_py_cap, py_caps};

// 2.T2
#[test]
fn python_network_import_detected() {
    assert!(
        has_py_cap(
            "import requests\nrequests.get('https://example.com')",
            Capability::Network
        ),
        "requests import should detect Network capability"
    );
}

// 2.T3
#[test]
fn python_subprocess_detected() {
    assert!(
        has_py_cap(
            "import subprocess\nsubprocess.run(['ls'])",
            Capability::ProcessExec
        ),
        "subprocess import should detect ProcessExec capability"
    );
}

// 2.T4
#[test]
fn python_crypto_detected() {
    assert!(
        has_py_cap("from cryptography.fernet import Fernet", Capability::Crypto),
        "cryptography import should detect Crypto capability"
    );
}

// 2.T5
#[test]
fn python_env_access_detected() {
    assert!(
        has_py_cap("import os\nos.getenv('SECRET')", Capability::EnvAccess),
        "os.getenv call should detect EnvAccess capability"
    );
}

// 2.T6
#[test]
fn python_filesystem_detected() {
    assert!(
        has_py_cap("f = open('/etc/passwd', 'r')", Capability::FileRead),
        "open() call should detect FileRead capability"
    );
}

// 2.T7
#[test]
fn python_ffi_detected() {
    assert!(
        has_py_cap("import ctypes", Capability::Ffi),
        "ctypes import should detect Ffi capability"
    );
}

// 2.T8
#[test]
fn python_clean_no_capabilities() {
    let caps = py_caps("x = 1 + 2\nprint(x)");
    assert!(
        caps.is_empty(),
        "clean Python should have no capabilities, got: {caps:?}"
    );
}

// 2.T9
#[test]
fn python_multiple_capabilities() {
    let caps = py_caps(
        "import requests\nfrom cryptography.fernet import Fernet\nimport os\nos.getenv('KEY')",
    );
    assert!(caps.contains(&Capability::Network), "should have Network");
    assert!(caps.contains(&Capability::Crypto), "should have Crypto");
    assert!(
        caps.contains(&Capability::EnvAccess),
        "should have EnvAccess"
    );
}

// Additional: string literal scanning
#[test]
fn python_endpoint_in_string_detected() {
    assert!(
        has_py_cap(
            "url = 'https://api.example.com/v1/data'",
            Capability::Network
        ),
        "URL string literal should detect Network capability"
    );
}

#[test]
fn python_pem_in_string_detected() {
    assert!(
        has_py_cap(
            "cert = '-----BEGIN CERTIFICATE-----\\nMIIBxTCC...'",
            Capability::Crypto
        ),
        "PEM block in string should detect Crypto capability"
    );
}

/// An import pattern names a whole module: a module whose name only begins
/// with the pattern is another module and carries none of its capability.
///
/// This case runs in every configuration, so the structured tier and the text
/// tier must give the same answer for the same file. Each line exercises one
/// path: a plain import, a `from` import, and a call through an alias.
#[test]
fn python_import_matches_whole_module_names_in_every_tier() {
    let source = concat!(
        "import subprocessor\n",
        "from hashlibrary import digest\n",
        "import subprocessor as sp\n",
        "sp.start()\n",
    );
    let findings = findings_for(source, "test.py", Language::Python);
    assert!(
        findings.is_empty(),
        "modules that only share a pattern's prefix must report nothing, got: {findings:?}"
    );
}

/// Every import form names its modules whole, in both tiers: the module
/// itself, a submodule, an alias, a second module after a comma, and a `from`
/// import each carry the module's capability.
///
/// `socketserver` is a network module in its own right: under whole-name
/// matching it needs its own table row, not a `socket` prefix.
#[test]
fn python_import_forms_carry_their_module_capability_in_every_tier() {
    for source in [
        "import socket\n",
        "import urllib.request\n",
        "import socket as s\n",
        "import os, socket\n",
        "from socket import create_connection\n",
        "from urllib.parse import urlparse\n",
        "import socketserver\n",
        "import\tsocket\n",
        "from\tsocket import create_connection\n",
    ] {
        assert_eq!(
            &*py_caps(source),
            &[Capability::Network],
            "{source:?} must report exactly Network"
        );
    }
}

// Verify language is set on findings
#[test]
fn python_findings_have_language_set() {
    let profile =
        analyze_file(Path::new("test.py"), "import requests", Language::Python).into_profile();
    assert!(
        !profile.findings.is_empty(),
        "the import must report at least one finding for the loop below to judge"
    );
    for finding in profile.findings.iter() {
        assert_eq!(
            finding.language,
            Some(Language::Python),
            "all Python findings should have language set"
        );
    }
}

/// An alias is a plain name, so the receiver of a long call chain is not read
/// whole at every link.
#[cfg(feature = "ts-python")]
#[test]
fn a_long_call_chain_beside_an_alias_reads_in_bounded_time() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
    let link = format!(".then(\"{}\")", "x".repeat(60));
    let source = format!(
        "import requests as r\nwork{}\nr.get(u)\n",
        link.repeat(150_000)
    );
    let started = std::time::Instant::now();
    let profile = analyze_file(Path::new("test.py"), &source, Language::Python).into_profile();
    let elapsed = started.elapsed();
    assert!(
        profile
            .findings
            .iter()
            .any(|finding| &*finding.evidence == "r.get" && finding.location.line == 3),
        "the call on the alias is found"
    );
    assert!(elapsed < LIMIT, "took {elapsed:?}");
}
