//! The module, support, dependency, and release-order boundaries this design
//! states, read from tracked source and manifests only.
//!
//! Who may publish, and who may run the guards that decide it, is the release
//! authority's claim rather than this one: `pedant-core`'s
//! `code_intelligence_release_and_archive_owners_are_exact` requires each of
//! those routes to appear in exactly one tracked workflow. A weaker copy here
//! would agree with a second job that published from an ungated tree.

use std::path::{Path, PathBuf};

use crate::source::{
    assert_inventory, collect_sources, gate_tree, manifest_dir, read, support_tree, workspace_root,
};

/// Every module the gate family is required to hold, sorted.
pub(crate) const GATE_MODULES: &[&str] = &[
    "command.rs",
    "error.rs",
    "evidence.rs",
    "mod.rs",
    "project.rs",
];

/// Every gate CLI support module, sorted.
const GATE_SUPPORT_MODULES: &[&str] = &[
    "boundaries.rs",
    "budgets.rs",
    "capability_modes.rs",
    "catalog.rs",
    "ceilings.rs",
    "failures.rs",
    "fixture.rs",
    "output.rs",
    "ownership.rs",
    "project.rs",
    "release_ownership.rs",
    "semantic.rs",
    "source.rs",
    "topology.rs",
];

/// The package-shared support tree: the one process guard, the one `pedant`
/// run built on it, and the one subcommand run built on that.
const PACKAGE_SUPPORT_MODULES: &[&str] = &["pedant_run.rs", "process_guard.rs", "subcommand.rs"];

/// Every call that starts a child process or waits on one.
///
/// `Command::new` names the builder and the other four are the only standard
/// calls that run what it built, so a module that holds none of them starts no
/// child of its own.
const SPAWN_CALLS: &[&str] = &[
    "Command::new(",
    ".spawn()",
    ".output()",
    ".status()",
    ".wait_with_output()",
];

/// The only test module of this package that may start a child: the guard
/// that bounds every wait and reaps every tree.
const SPAWN_OWNERS: &[&str] = &["package_support/process_guard.rs"];

/// Policy vocabulary the topology library may not own.
const FORBIDDEN_IN_GRAPH: &[&str] = &[
    "GateVerdict",
    "GateSeverity",
    "GateConfig",
    "ModuleBoundaryConfig",
    "ModuleBoundaryInput",
    "evaluate_module_boundary_rules",
];

/// The module, support, dependency, and release boundaries this design states.
pub(crate) fn repository_boundaries_are_exact() {
    assert_inventory(&gate_tree(), GATE_MODULES);
    assert_inventory(&support_tree(), GATE_SUPPORT_MODULES);
    assert_inventory(
        &manifest_dir().join("tests/package_support"),
        PACKAGE_SUPPORT_MODULES,
    );

    production_source_holds_no_tests();
    crate::release_ownership::dependency_edge_is_versioned_and_ordered(
        &read(&manifest_dir().join("Cargo.toml")),
        &read(&workspace_root().join("pedant-graph/Cargo.toml")),
        &read(&workspace_root().join("release-plz.toml")),
    );
    graph_holds_no_policy_owner();
}

fn production_source_holds_no_tests() {
    let mut sources = Vec::new();
    collect_sources(&manifest_dir().join("src"), &mut sources);
    assert!(sources.len() > 10, "the production tree was located");
    for path in &sources {
        let source = read(path);
        assert!(
            !source.contains("#[test]") && !source.contains("mod tests"),
            "{} must hold no inline test",
            path.display()
        );
    }
}

fn graph_holds_no_policy_owner() {
    let mut sources: Vec<PathBuf> = Vec::new();
    collect_sources(&workspace_root().join("pedant-graph/src"), &mut sources);
    assert!(sources.len() > 1, "the graph production tree was located");
    for path in &sources {
        let source = read(path);
        let present: Vec<&str> = FORBIDDEN_IN_GRAPH
            .iter()
            .copied()
            .filter(|token| source.contains(token))
            .collect();
        assert!(
            present.is_empty(),
            "{} must not own {present:?}",
            path.display()
        );
    }
}

/// Every child a test of this package starts runs under the shared guard.
///
/// `docs/testing.md` "Guarded children" requires one guard to own each child,
/// and every read and every wait to run under a timeout. A helper that spawns
/// directly bypasses all four rules at once: a child that never exits hangs
/// the suite, and a panic before the wait leaks it. So the guard is the one
/// module whose code may start a child, and every other module reaches it.
/// Fixture text that merely spells a call is not code, so string literals,
/// character literals, and comments are blanked before the scan.
pub(crate) fn package_children_spawn_only_through_the_shared_guard() {
    let tests = manifest_dir().join("tests");
    let mut sources = Vec::new();
    collect_sources(&tests, &mut sources);
    assert!(sources.len() > 10, "the package test tree was located");
    let mut spawning: Vec<String> = sources
        .iter()
        .filter(|path| starts_a_child(&code_only(&read(path))))
        .map(|path| relative_label(path, &tests))
        .collect();
    spawning.sort();
    assert_eq!(
        spawning, SPAWN_OWNERS,
        "only the shared process guard may start a child of this package's tests"
    );
}

fn starts_a_child(code: &str) -> bool {
    SPAWN_CALLS.iter().any(|call| code.contains(call))
}

/// One test source spelled relative to the package test tree, `/`-separated.
fn relative_label(path: &Path, tests: &Path) -> String {
    path.strip_prefix(tests)
        .expect("every collected source lies beneath the test tree")
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<String>>()
        .join("/")
}

/// One source with every string literal, character literal, and line comment
/// replaced by a space.
fn code_only(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    let mut at = 0;
    while let Some(next) = source[at..].chars().next() {
        let skipped = non_code_length(&source[at..]);
        match skipped {
            0 => {
                code.push(next);
                at += next.len_utf8();
            }
            length => {
                code.push(' ');
                at += length;
            }
        }
    }
    code
}

/// How many bytes of non-code open `rest`, or zero when code opens it.
fn non_code_length(rest: &str) -> usize {
    match rest.as_bytes() {
        [b'/', b'/', ..] => rest.find('\n').unwrap_or(rest.len()),
        [b'r', b'"' | b'#', ..] => raw_string_length(rest),
        [b'"', ..] => string_length(rest),
        [b'\'', ..] => char_literal_length(rest),
        _ => 0,
    }
}

/// A quoted string, escapes included, from its opening quote to its closing one.
fn string_length(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let mut at = 1;
    while at < bytes.len() && bytes[at] != b'"' {
        at += match bytes[at] {
            b'\\' => 2,
            _ => 1,
        };
    }
    (at + 1).min(bytes.len())
}

/// A raw string, or zero when the `r` opens a raw identifier instead.
fn raw_string_length(rest: &str) -> usize {
    let hashes = rest[1..].bytes().take_while(|byte| *byte == b'#').count();
    let body = 1 + hashes;
    if rest.as_bytes().get(body) != Some(&b'"') {
        return 0;
    }
    let terminator = format!("\"{}", "#".repeat(hashes));
    rest[body + 1..]
        .find(&terminator)
        .map_or(rest.len(), |end| body + 1 + end + terminator.len())
}

/// A character literal, or zero when the quote opens a lifetime.
fn char_literal_length(rest: &str) -> usize {
    let Some(first) = rest[1..].chars().next() else {
        return 0;
    };
    let after_first = 1 + first.len_utf8();
    match (first, rest[after_first..].starts_with('\'')) {
        ('\\', _) => rest[2..].find('\'').map_or(0, |end| 2 + end + 1),
        (_, true) => after_first + 1,
        (_, false) => 0,
    }
}
