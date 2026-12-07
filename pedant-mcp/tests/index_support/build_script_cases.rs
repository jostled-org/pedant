//! Which file the index analyzes as a crate's build script.
//!
//! Cargo runs `package.build` when it names a path, runs nothing when it is
//! `false`, and otherwise runs `build.rs` beside the manifest. The index has to
//! state the same answer at startup and after a reindex, so one file never has
//! two execution contexts.

use std::collections::BTreeSet;

use pedant_mcp::index::WorkspaceIndex;
use pedant_types::ExecutionContext;

use crate::reindex_support::assert_reindexed;
use crate::workspace_fixtures::make_build_key_workspace;

/// The two scripts the fixture writes, either of which can be the build script.
const SCRIPTS: [&str; 2] = ["build.rs", "tools/gen.rs"];

/// One `package.build` setting and the scripts Cargo runs for it.
struct BuildKeyRow {
    key: Option<&'static str>,
    build_scripts: &'static [&'static str],
}

const ROWS: [BuildKeyRow; 4] = [
    BuildKeyRow {
        key: None,
        build_scripts: &["build.rs"],
    },
    BuildKeyRow {
        key: Some("build = true"),
        build_scripts: &["build.rs"],
    },
    BuildKeyRow {
        key: Some("build = \"tools/gen.rs\""),
        build_scripts: &["tools/gen.rs"],
    },
    BuildKeyRow {
        key: Some("build = false"),
        build_scripts: &[],
    },
];

/// The fixture scripts the index holds, and those whose findings run as a
/// build hook.
fn indexed_scripts(index: &WorkspaceIndex, root: &std::path::Path) -> [BTreeSet<&'static str>; 2] {
    let mut indexed = BTreeSet::new();
    let mut build_hooks = BTreeSet::new();
    for script in SCRIPTS {
        let key = root.join(script).to_string_lossy().into_owned();
        let Some(result) = index.file_result(&key) else {
            continue;
        };
        indexed.insert(script);
        let runs_as_build_hook = result
            .capabilities
            .profile
            .findings
            .iter()
            .any(|finding| finding.execution_context == Some(ExecutionContext::BuildHook));
        if runs_as_build_hook {
            build_hooks.insert(script);
        }
    }
    [indexed, build_hooks]
}

#[test]
fn package_build_decides_the_build_script_at_startup_and_on_reindex() {
    for row in ROWS {
        let tmp = make_build_key_workspace(row.key);
        let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
        let expected: BTreeSet<&str> = row.build_scripts.iter().copied().collect();

        let [indexed, build_hooks] = indexed_scripts(&index, tmp.path());
        assert_eq!(indexed, expected, "{:?}: indexed at startup", row.key);
        assert_eq!(
            build_hooks, expected,
            "{:?}: a build hook at startup",
            row.key
        );

        for script in SCRIPTS {
            assert_reindexed(&mut index, &tmp.path().join(script));
        }
        let [indexed, build_hooks] = indexed_scripts(&index, tmp.path());
        assert_eq!(indexed, expected, "{:?}: indexed after a reindex", row.key);
        assert_eq!(
            build_hooks, expected,
            "{:?}: a build hook after a reindex",
            row.key
        );
    }
}
