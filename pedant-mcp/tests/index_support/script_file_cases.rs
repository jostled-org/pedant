//! A script with no extension is indexed by its shebang, at startup and after
//! each change. One that is deleted has no shebang left to read, so its stored
//! path drops it.

use std::path::Path;

use pedant_mcp::index::WorkspaceIndex;
use pedant_types::{Capability, Language};

use crate::reindex_support::assert_reindexed;
use crate::workspace_fixtures::{make_single_crate_workspace, write_file};

const FETCH: &str = "#!/bin/sh\ncurl -s https://example.com\n";

/// The capabilities indexed for `path`, or `None` where it has no result.
fn indexed(index: &WorkspaceIndex, path: &Path) -> Option<Vec<(Capability, Option<Language>)>> {
    index.file_result(&path.to_string_lossy()).map(|result| {
        result
            .capabilities
            .profile
            .findings
            .iter()
            .map(|finding| (finding.capability, finding.language))
            .collect()
    })
}

#[test]
fn script_with_no_extension_follows_its_shebang() {
    let workspace = make_single_crate_workspace();
    let tools = workspace.path().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    let (script, notes) = (tools.join("fetch"), tools.join("NOTES"));
    write_file(&script, FETCH);
    write_file(&notes, "curl -s https://example.com\n");

    let mut index = WorkspaceIndex::build(workspace.path(), None).unwrap();
    let network = (Capability::Network, Some(Language::Bash));
    assert!(indexed(&index, &script).is_some_and(|found| found.contains(&network)));
    assert_eq!(indexed(&index, &notes), None, "no shebang, no language");

    // A first line gives the file a language, and takes it away again.
    write_file(&notes, FETCH);
    assert_reindexed(&mut index, &notes);
    assert!(indexed(&index, &notes).is_some_and(|found| found.contains(&network)));
    write_file(&notes, "plain text\n");
    assert_reindexed(&mut index, &notes);
    assert_eq!(indexed(&index, &notes), None);

    std::fs::remove_file(&script).unwrap();
    assert_reindexed(&mut index, &script);
    assert_eq!(indexed(&index, &script), None, "a deleted script is gone");
}

/// A `setup.py` is a source wherever it sits, not only in the crate root.
#[test]
fn setup_script_below_the_root_is_indexed() {
    let workspace = make_single_crate_workspace();
    let package = workspace.path().join("python");
    std::fs::create_dir_all(&package).unwrap();
    let script = package.join("setup.py");
    write_file(&script, "import subprocess\nsubprocess.run(args)\n");
    let index = WorkspaceIndex::build(workspace.path(), None).unwrap();
    assert!(indexed(&index, &script).is_some_and(|found| {
        found.contains(&(Capability::ProcessExec, Some(Language::Python)))
    }));
}
