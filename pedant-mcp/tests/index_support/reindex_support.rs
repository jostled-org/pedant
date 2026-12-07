//! How the index cases read a file again and check what the read found.

use std::path::Path;

use pedant_mcp::index::{IndexError, WorkspaceIndex};

/// Read `path` again, alone, and require the read to succeed.
pub(crate) fn assert_reindexed(index: &mut WorkspaceIndex, path: &Path) {
    let paths = [path.to_path_buf()];
    let failures = index.reindex_files(&paths);
    assert!(
        failures.is_empty(),
        "{} must be read again: {failures:?}",
        path.display()
    );
}

/// The one failure a read of one path gave back.
pub(crate) fn only_failure(failures: Vec<(&Path, IndexError)>) -> IndexError {
    let mut failures = failures.into_iter();
    match (failures.next(), failures.next()) {
        (Some((_, error)), None) => error,
        (first, second) => panic!("expected one failure, got {first:?} and {second:?}"),
    }
}
