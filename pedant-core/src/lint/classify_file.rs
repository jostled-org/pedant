//! What a file on disk is, when its name alone cannot say.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;

use pedant_syntax::{FileClassification, classify_path, detect_language};

/// The bytes of a file that can hold a shebang. Linux reads no more.
const SHEBANG_LIMIT: u64 = 256;

/// Classify the file at `path`: by its name, or by its shebang when the name
/// has no extension and states nothing.
///
/// Only the start of the file is read. A path that holds no regular file, such
/// as a pipe or a deleted script, is unsupported.
///
/// # Errors
///
/// The file has no extension and could not be read, so what it is stays
/// unknown.
pub fn classify_file(path: &Path) -> io::Result<FileClassification> {
    match classify_path(path) {
        FileClassification::Unsupported if path.extension().is_none() => by_shebang(path),
        classification => Ok(classification),
    }
}

fn by_shebang(path: &Path) -> io::Result<FileClassification> {
    let head = match read_head(path) {
        Ok(head) => head,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(FileClassification::Unsupported);
        }
        Err(error) => return Err(error),
    };
    Ok(detect_language(path, &String::from_utf8_lossy(&head))
        .map_or(FileClassification::Unsupported, FileClassification::Source))
}

/// The first bytes of a regular file, or none for anything else: opening a
/// pipe would wait for its writer.
fn read_head(path: &Path) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    if path.metadata()?.is_file() {
        File::open(path)?
            .take(SHEBANG_LIMIT)
            .read_to_end(&mut head)?;
    }
    Ok(head)
}
