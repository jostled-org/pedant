//! What the JavaScript and TypeScript scanners report from the syntax tree:
//! call sites, constructors, and member reads, which text cannot tell apart
//! from comments, strings, and longer names.

use pedant_types::{Capability, CapabilityFinding, FindingOrigin, Language};

use crate::language_probe::findings_for;

/// Each path and language this build reads with a grammar. A `.ts` file in a
/// build with only the JavaScript grammar falls to the text tier, which these
/// cases are not about.
fn dialects() -> Vec<(&'static str, Language)> {
    let mut dialects = Vec::new();
    if cfg!(feature = "ts-javascript") {
        dialects.push(("test.js", Language::JavaScript));
    }
    if cfg!(feature = "ts-typescript") {
        dialects.push(("test.ts", Language::TypeScript));
        dialects.push(("test.tsx", Language::TypeScript));
    }
    dialects
}

/// The `(capability, evidence)` pairs one source reports in `path`, in order.
fn pairs(source: &str, (path, language): (&str, Language)) -> Vec<(Capability, String)> {
    findings_for(source, path, language)
        .iter()
        .map(|f| (f.capability, f.evidence.to_string()))
        .collect()
}

/// Assert each row's source reports its capability with its evidence.
fn assert_reports(rows: &[(&str, Capability, &str)]) {
    for dialect in dialects() {
        for &(source, capability, evidence) in rows {
            let found = pairs(source, dialect);
            assert!(
                found
                    .iter()
                    .any(|(cap, ev)| *cap == capability && ev == evidence),
                "{source} in {} must report {capability} with evidence {evidence}, got {found:?}",
                dialect.0
            );
        }
    }
}

/// Assert each source reports no finding of `capability`.
fn assert_silent(sources: &[&str], capability: Capability) {
    for dialect in dialects() {
        for source in sources {
            let found = pairs(source, dialect);
            assert!(
                found.iter().all(|(cap, _)| *cap != capability),
                "{source} in {} must not report {capability}, got {found:?}",
                dialect.0
            );
        }
    }
}

#[test]
fn structured_call_sites_ignore_comments_strings_and_suffixes() {
    assert_silent(
        &[
            "// we used to fetch(\"https://example.com\") here\nconst x = 1;",
            "const note = 'call fetch(url) later';",
            "const r = prefetch('x');",
            "/* process.env.SECRET */ const y = 2;",
            "const myprocess = { env: 1 }; const z = myprocess.env;",
        ],
        Capability::Network,
    );
    assert_silent(
        &[
            "/* process.env.SECRET */ const y = 2;",
            "const myprocess = { env: 1 }; const z = myprocess.env;",
        ],
        Capability::EnvAccess,
    );
    assert_reports(&[
        ("fetch('/api');", Capability::Network, "fetch"),
        ("await globalThis.fetch(url);", Capability::Network, "fetch"),
        ("window.fetch(url);", Capability::Network, "fetch"),
        (
            "const k = process.env.API_KEY;",
            Capability::EnvAccess,
            "process.env",
        ),
        (
            "const k = process.env['API_KEY'];",
            Capability::EnvAccess,
            "process.env",
        ),
    ]);
}

/// One `process.env.X` read is one finding, at the start of the expression.
#[test]
fn one_member_read_is_one_finding_at_its_start() {
    for (path, language) in dialects() {
        let findings = findings_for("const key = process.env.API_KEY;", path, language);
        let env: Vec<&CapabilityFinding> = findings
            .iter()
            .filter(|f| f.capability == Capability::EnvAccess)
            .collect();
        assert_eq!(
            env.len(),
            1,
            "one read, one finding in {path}: {findings:?}"
        );
        assert_eq!((env[0].location.line, env[0].location.column), (1, 13));
        assert_eq!(env[0].origin, Some(FindingOrigin::CodeSite));
    }
}

#[test]
fn fs_write_functions_give_file_write() {
    assert_reports(&[
        (
            "import { writeFileSync } from 'fs';",
            Capability::FileWrite,
            "fs.writeFileSync",
        ),
        (
            "import { rm as remove } from 'node:fs/promises';",
            Capability::FileWrite,
            "fs.rm",
        ),
        (
            "import fs from 'fs';\nfs.appendFileSync('a', 'b');",
            Capability::FileWrite,
            "fs.appendFileSync",
        ),
        (
            "import * as fsp from 'fs/promises';\nawait fsp.mkdir('d');",
            Capability::FileWrite,
            "fs.mkdir",
        ),
        (
            "const fs = require('fs');\nfs.unlinkSync('a');",
            Capability::FileWrite,
            "fs.unlinkSync",
        ),
        (
            "const { renameSync } = require('node:fs');",
            Capability::FileWrite,
            "fs.renameSync",
        ),
        (
            "import fs from 'fs';\nawait fs.promises.writeFile('a', 'b');",
            Capability::FileWrite,
            "fs.writeFile",
        ),
        (
            "import fse from 'fs-extra';\nfse.outputJsonSync('a', {});",
            Capability::FileWrite,
            "fs-extra.outputJsonSync",
        ),
        (
            "function save() { fs.writeFileSync('a', 'b'); }\nconst fs = require('fs');",
            Capability::FileWrite,
            "fs.writeFileSync",
        ),
    ]);
    assert_silent(
        &[
            "import { readFileSync } from 'fs';\nreadFileSync('a');",
            "import fs from 'fs';\nfs.readFileSync('a');",
            "const store = new Map();\nstore.writeFileSync('a');",
            "import path from 'path';\npath.rm('a');",
        ],
        Capability::FileWrite,
    );
}

/// Each runtime module, constructor, call, and member read, with the
/// capability and evidence it reports.
const RUNTIME_APIS: &[(&str, Capability, &str)] = &[
    ("import net from 'net';", Capability::Network, "net"),
    (
        "import dgram from 'node:dgram';",
        Capability::Network,
        "dgram",
    ),
    ("import tls from 'tls';", Capability::Network, "tls"),
    (
        "import dns from 'dns/promises';",
        Capability::Network,
        "dns",
    ),
    ("import http2 from 'http2';", Capability::Network, "http2"),
    (
        "import { request } from 'undici';",
        Capability::Network,
        "undici",
    ),
    ("import WebSocket from 'ws';", Capability::Network, "ws"),
    (
        "import cluster from 'cluster';",
        Capability::ProcessExec,
        "cluster",
    ),
    (
        "const s = new WebSocket('wss://h');",
        Capability::Network,
        "WebSocket",
    ),
    (
        "const e = new EventSource(url);",
        Capability::Network,
        "EventSource",
    ),
    (
        "const x = new XMLHttpRequest();",
        Capability::Network,
        "XMLHttpRequest",
    ),
    (
        "navigator.sendBeacon(url, body);",
        Capability::Network,
        "navigator.sendBeacon",
    ),
    ("Bun.spawn(['ls']);", Capability::ProcessExec, "Bun.spawn"),
    (
        "new Deno.Command('ls');",
        Capability::ProcessExec,
        "Deno.Command",
    ),
    (
        "Deno.run({ cmd: ['ls'] });",
        Capability::ProcessExec,
        "Deno.run",
    ),
    (
        "const h = Deno.env.get('HOME');",
        Capability::EnvAccess,
        "Deno.env",
    ),
    ("const h = Bun.env.HOME;", Capability::EnvAccess, "Bun.env"),
    (
        "const m = import.meta.env.MODE;",
        Capability::EnvAccess,
        "import.meta.env",
    ),
    (
        "await Bun.write('a', 'b');",
        Capability::FileWrite,
        "Bun.write",
    ),
    (
        "await Deno.writeTextFile('a', 'b');",
        Capability::FileWrite,
        "Deno.writeTextFile",
    ),
    (
        "await Deno.readTextFile('a');",
        Capability::FileRead,
        "Deno.readTextFile",
    ),
    ("const t = Date.now();", Capability::SystemTime, "Date.now"),
    (
        "const t = performance.now();",
        Capability::SystemTime,
        "performance.now",
    ),
    (
        "const d = new Date();",
        Capability::SystemTime,
        "new Date()",
    ),
];

#[test]
fn runtime_apis_name_their_capability() {
    assert_reports(RUNTIME_APIS);
    assert_silent(
        &[
            "const d = new Date(0);",
            "const d = new Date('2026-01-01');",
        ],
        Capability::SystemTime,
    );
}

#[test]
fn dynamic_code_sites_are_detected() {
    assert_reports(&[
        ("eval('1 + 1');", Capability::DynamicCode, "eval"),
        (
            "const f = new Function('a', 'return a');",
            Capability::DynamicCode,
            "Function",
        ),
        (
            "const f = Function('return 1');",
            Capability::DynamicCode,
            "Function",
        ),
        ("import vm from 'node:vm';", Capability::DynamicCode, "vm"),
        (
            "setTimeout('tick()', 10);",
            Capability::DynamicCode,
            "setTimeout(string)",
        ),
        (
            "setInterval(`run(${n})`, 10);",
            Capability::DynamicCode,
            "setInterval(string)",
        ),
        (
            "const m = await import(name);",
            Capability::DynamicCode,
            "import(expr)",
        ),
        (
            "const m = await import(`./${name}.js`);",
            Capability::DynamicCode,
            "import(expr)",
        ),
        (
            "const m = require(name);",
            Capability::DynamicCode,
            "require(expr)",
        ),
    ]);
    assert_silent(
        &[
            "setTimeout(tick, 10);",
            "setTimeout(() => tick(), 10);",
            "const m = await import('./literal.js');",
            "const m = require('./literal');",
            "const engine = { eval: (x) => x }; engine.eval('1');",
            "// eval('x')\nconst a = 1;",
        ],
        Capability::DynamicCode,
    );
}

/// A literal dynamic import names its module the way a static one does.
#[test]
fn literal_dynamic_import_reports_its_module() {
    for dialect in dialects() {
        let found = pairs("const cp = await import('child_process');", dialect);
        assert!(
            found.contains(&(Capability::ProcessExec, "child_process".to_string())),
            "import('child_process') in {} names the module, got {found:?}",
            dialect.0
        );
    }
}
