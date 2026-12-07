//! What the JavaScript and TypeScript scanners report, at the regex tier.

use pedant_types::{Capability, Language};

use crate::language_probe::{caps_for, findings_for, js_caps};

// 3.T2
#[test]
fn js_network_detected() {
    let caps = js_caps("const axios = require('axios');");
    assert!(
        caps.contains(&Capability::Network),
        "require('axios') should detect Network, got: {caps:?}"
    );
}

// 3.T3
#[test]
fn js_filesystem_detected() {
    let caps = js_caps("const fs = require('fs');");
    assert!(
        caps.contains(&Capability::FileRead),
        "require('fs') should detect FileRead, got: {caps:?}"
    );
}

// 3.T4
#[test]
fn js_process_exec_detected() {
    let caps = js_caps("const { exec } = require('child_process');");
    assert!(
        caps.contains(&Capability::ProcessExec),
        "require('child_process') should detect ProcessExec, got: {caps:?}"
    );
}

// 3.T5
#[test]
fn ts_es_import_detected() {
    let caps = caps_for(
        "import { readFileSync } from 'fs';",
        "test.ts",
        Language::TypeScript,
    );
    assert!(
        caps.contains(&Capability::FileRead),
        "ES import of 'fs' should detect FileRead, got: {caps:?}"
    );
}

// 3.T6
#[test]
fn js_env_access_detected() {
    let caps = js_caps("const key = process.env.API_KEY;");
    assert!(
        caps.contains(&Capability::EnvAccess),
        "process.env should detect EnvAccess, got: {caps:?}"
    );
}

// 3.T7
#[test]
fn js_fetch_call_detected() {
    let caps = js_caps("fetch('https://api.example.com')");
    assert!(
        caps.contains(&Capability::Network),
        "fetch() should detect Network, got: {caps:?}"
    );
}

// 3.T14
#[test]
fn js_clean_no_capabilities() {
    let caps = js_caps("const x = 1 + 2; console.log(x);");
    assert!(
        caps.is_empty(),
        "clean JS should have no capabilities, got: {caps:?}"
    );
}

/// Node's `node:` scheme names the same built-in module as the bare name, so
/// it reports the same capability with the same evidence, in either tier.
#[test]
fn node_scheme_imports_match_their_module() {
    let rows: &[(&str, Capability, &str)] = &[
        (
            "import { readFileSync } from 'node:fs';",
            Capability::FileRead,
            "fs",
        ),
        (
            "import { readFile } from 'node:fs/promises';",
            Capability::FileRead,
            "fs",
        ),
        (
            "const cp = require('node:child_process');",
            Capability::ProcessExec,
            "child_process",
        ),
        ("import http from 'node:http';", Capability::Network, "http"),
        (
            "import { createHash } from 'node:crypto';",
            Capability::Crypto,
            "crypto",
        ),
    ];
    for &(source, capability, evidence) in rows {
        let findings = findings_for(source, "test.ts", Language::TypeScript);
        assert!(
            findings
                .iter()
                .any(|f| f.capability == capability && &*f.evidence == evidence),
            "{source} must report {capability} with evidence {evidence}, got {findings:?}"
        );
    }
}

/// A scheme Node does not own names no built-in, so it matches nothing.
#[test]
fn only_the_node_scheme_is_stripped() {
    let caps = js_caps("import x from 'npm:fs';");
    assert!(caps.is_empty(), "npm:fs names no built-in, got {caps:?}");
}

/// A build with no JavaScript or TypeScript grammar reads the newer runtime
/// APIs and code built at runtime from the text, one line at a time.
#[cfg(not(any(feature = "ts-javascript", feature = "ts-typescript")))]
#[test]
fn text_tier_reads_runtime_apis_and_dynamic_code() {
    let rows: &[(&str, Capability, &str)] = &[
        ("eval('1 + 1');", Capability::DynamicCode, "eval"),
        (
            "const f = new Function('return 1');",
            Capability::DynamicCode,
            "Function",
        ),
        ("import vm from 'node:vm';", Capability::DynamicCode, "vm"),
        (
            "const s = new WebSocket(url);",
            Capability::Network,
            "WebSocket",
        ),
        (
            "navigator.sendBeacon(url, b);",
            Capability::Network,
            "navigator.sendBeacon",
        ),
        (
            "const h = Deno.env.get('HOME');",
            Capability::EnvAccess,
            "Deno.env",
        ),
        (
            "const m = import.meta.env.MODE;",
            Capability::EnvAccess,
            "import.meta.env",
        ),
        ("Bun.spawn(['ls']);", Capability::ProcessExec, "Bun.spawn"),
        ("const t = Date.now();", Capability::SystemTime, "Date.now"),
    ];
    for &(source, capability, evidence) in rows {
        let findings = findings_for(source, "test.js", Language::JavaScript);
        assert!(
            findings
                .iter()
                .any(|f| f.capability == capability && &*f.evidence == evidence),
            "{source} must report {capability} with evidence {evidence}, got {findings:?}"
        );
    }
}
