//! What each module and text-tier call means: the tables both tiers read.
//!
//! The tree tier's own tables live beside the one reader each has: call
//! sites in `sites`, `fs` writes in `fs_writes`.

use pedant_types::Capability;

use crate::string_analysis::matches_module_prefix;

/// Module name prefix mapped to capability. First match wins, and the
/// pattern is the evidence.
const IMPORT_PATTERNS: &[(&str, Capability)] = &[
    // Network
    ("http", Capability::Network),
    ("https", Capability::Network),
    ("http2", Capability::Network),
    ("net", Capability::Network),
    ("dgram", Capability::Network),
    ("tls", Capability::Network),
    ("dns", Capability::Network),
    ("axios", Capability::Network),
    ("node-fetch", Capability::Network),
    ("got", Capability::Network),
    ("undici", Capability::Network),
    ("ws", Capability::Network),
    // Filesystem
    ("fs", Capability::FileRead),
    ("fs-extra", Capability::FileRead),
    // Process execution
    ("child_process", Capability::ProcessExec),
    ("cluster", Capability::ProcessExec),
    ("execa", Capability::ProcessExec),
    ("shelljs", Capability::ProcessExec),
    // Env access
    ("dotenv", Capability::EnvAccess),
    // Crypto
    ("crypto", Capability::Crypto),
    ("bcrypt", Capability::Crypto),
    ("jose", Capability::Crypto),
    // FFI
    ("ffi-napi", Capability::Ffi),
    ("node-ffi", Capability::Ffi),
    // Code built at runtime
    ("vm", Capability::DynamicCode),
];

/// Text-tier call-site pattern: a fragment of a line and what it means.
pub(super) const CALL_SITE_PATTERNS: &[(&str, Capability, &str)] = &[
    ("fetch(", Capability::Network, "fetch"),
    ("new WebSocket(", Capability::Network, "WebSocket"),
    ("new EventSource(", Capability::Network, "EventSource"),
    ("new XMLHttpRequest(", Capability::Network, "XMLHttpRequest"),
    (
        "navigator.sendBeacon(",
        Capability::Network,
        "navigator.sendBeacon",
    ),
    ("process.env", Capability::EnvAccess, "process.env"),
    ("Deno.env", Capability::EnvAccess, "Deno.env"),
    ("Bun.env", Capability::EnvAccess, "Bun.env"),
    ("import.meta.env", Capability::EnvAccess, "import.meta.env"),
    ("Bun.spawn", Capability::ProcessExec, "Bun.spawn"),
    ("Deno.Command(", Capability::ProcessExec, "Deno.Command"),
    ("Deno.run(", Capability::ProcessExec, "Deno.run"),
    ("Date.now(", Capability::SystemTime, "Date.now"),
    (
        "performance.now(",
        Capability::SystemTime,
        "performance.now",
    ),
    ("eval(", Capability::DynamicCode, "eval"),
    ("new Function(", Capability::DynamicCode, "Function"),
];

/// The module a specifier names, with Node's `node:` scheme taken off:
/// `node:fs` is the built-in `fs`.
pub(super) fn bare_module(name: &str) -> &str {
    name.strip_prefix("node:").unwrap_or(name)
}

/// The table row a module specifier matches, if any.
pub(super) fn module_pattern(name: &str) -> Option<(&'static str, Capability)> {
    let bare = bare_module(name);
    IMPORT_PATTERNS
        .iter()
        .find(|&&(pattern, _)| matches_module_prefix(bare, pattern, b'/'))
        .copied()
}
