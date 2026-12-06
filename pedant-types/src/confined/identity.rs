//! The confined open where no held-directory walk exists: open by name, then
//! prove the handle is the file the path names.

use std::fs::{File, Metadata};
use std::path::Path;

use super::error::ConfinedOpenError;

/// Open `path` by name and prove the handle is the file `root` holds there.
pub(super) fn open<Before: FnMut(&Path)>(
    root: &Path,
    path: &Path,
    mut before_step: Before,
) -> Result<File, ConfinedOpenError> {
    before_step(path);
    let file = File::open(path).map_err(ConfinedOpenError::Unreadable)?;
    confirm(file, root, path)
}

/// Prove an already open `file` is the file `path` names inside `root`: the
/// path, resolved again, lands inside the root and names the same file.
fn confirm(file: File, root: &Path, path: &Path) -> Result<File, ConfinedOpenError> {
    let opened = file.metadata().map_err(ConfinedOpenError::Unreadable)?;
    let landing = std::fs::canonicalize(path).map_err(ConfinedOpenError::Unreadable)?;
    if !landing.starts_with(root) {
        return Err(ConfinedOpenError::Escaped { landing });
    }
    let named = std::fs::metadata(&landing).map_err(ConfinedOpenError::Unreadable)?;
    match same_file(&opened, &named)? {
        true => Ok(file),
        false => Err(ConfinedOpenError::Replaced),
    }
}

/// Whether two inspections describe one file, as far as stable Windows
/// metadata can say: its creation and last write times, length, and
/// attributes.
#[cfg(windows)]
fn same_file(opened: &Metadata, named: &Metadata) -> Result<bool, ConfinedOpenError> {
    use std::os::windows::fs::MetadataExt;
    let fingerprint = |metadata: &Metadata| {
        (
            metadata.creation_time(),
            metadata.last_write_time(),
            metadata.file_size(),
            metadata.file_attributes(),
        )
    };
    Ok(fingerprint(opened) == fingerprint(named))
}

/// No file identity is stated on this platform, so no handle can be proved.
#[cfg(not(windows))]
fn same_file(opened: &Metadata, named: &Metadata) -> Result<bool, ConfinedOpenError> {
    Err(ConfinedOpenError::Unreadable(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "this platform states no file identity, so the {}-byte file opened cannot be \
             proved to be the {}-byte file the path names",
            opened.len(),
            named.len()
        ),
    )))
}
