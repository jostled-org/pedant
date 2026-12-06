//! The groups a crate's gate verdicts are judged in.
//!
//! A capability-combination rule asks whether one program does two things. A
//! crate's library, its build script, and its npm install hook are three
//! programs, even where two of them are written in one language, so the index
//! must never read their findings as one summary.

use std::fs;

use pedant_mcp::index::WorkspaceIndex;

use crate::workspace_fixtures::write_file;

/// A procedural macro library that spawns nothing.
const QUIET_PROC_MACRO: &str = concat!(
    "use proc_macro::TokenStream;\n",
    "#[proc_macro]\n",
    "pub fn echo(input: TokenStream) -> TokenStream { input }\n",
);

/// A procedural macro library that spawns a process itself.
const SPAWNING_PROC_MACRO: &str = concat!(
    "use proc_macro::TokenStream;\n",
    "use std::process::Command;\n",
    "#[proc_macro]\n",
    "pub fn echo(input: TokenStream) -> TokenStream {\n",
    "    let _ = Command::new(\"rustc\").status();\n",
    "    input\n",
    "}\n",
);

/// A build script that probes the compiler, as version-detecting crates do.
const RUSTC_PROBE_BUILD_SCRIPT: &str = concat!(
    "use std::process::Command;\n",
    "fn main() { let _ = Command::new(\"rustc\").arg(\"--version\").status(); }\n",
);

/// An npm manifest whose only finding is its `postinstall` hook.
const POSTINSTALL_MANIFEST: &str =
    "{\n  \"name\": \"demo\",\n  \"scripts\": {\n    \"postinstall\": \"node setup.js\"\n  }\n}\n";

/// A one-crate workspace with `library` as `src/lib.rs`, a build script that
/// runs `rustc`, and an npm `postinstall` hook.
fn macro_crate_with_hooks(library: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("src")).unwrap();
    write_file(
        &tmp.path().join("Cargo.toml"),
        "[package]\nname = \"macro-hooks\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&tmp.path().join("src/lib.rs"), library);
    write_file(&tmp.path().join("build.rs"), RUSTC_PROBE_BUILD_SCRIPT);
    write_file(&tmp.path().join("package.json"), POSTINSTALL_MANIFEST);
    tmp
}

/// Every rule the index fired for the crate.
fn crate_rules(index: &WorkspaceIndex) -> Box<[&'static str]> {
    index
        .crate_verdicts("macro-hooks")
        .expect("macro-hooks is indexed")
        .iter()
        .map(|verdict| verdict.rule)
        .collect()
}

/// A build script and a library that share Rust stay two programs, and an npm
/// hook joins neither.
///
/// The build script and the hook each spawn a process and the library is a
/// procedural macro. Read as one crate summary they would state
/// `proc-macro-exec`, a deny rule about a macro that spawns nothing.
#[test]
fn crate_gate_keeps_build_and_install_hooks_out_of_runtime_rules() {
    let tmp = macro_crate_with_hooks(QUIET_PROC_MACRO);
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let rules = crate_rules(&index);

    assert!(
        rules.contains(&"build-script-exec"),
        "the build script's own process is still judged, found: {rules:?}"
    );
    assert!(
        !rules.contains(&"proc-macro-exec"),
        "a build script or install hook must not make the macro spawn processes, found: {rules:?}"
    );
}

/// The control: a macro that spawns a process itself is still denied, so the
/// absence above is the grouping and not a rule that cannot fire.
#[test]
fn crate_gate_still_judges_a_macro_that_spawns_itself() {
    let tmp = macro_crate_with_hooks(SPAWNING_PROC_MACRO);
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let rules = crate_rules(&index);

    assert!(
        rules.contains(&"proc-macro-exec"),
        "a macro that spawns a process is proc-macro-exec, found: {rules:?}"
    );
}
