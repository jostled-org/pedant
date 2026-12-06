use std::io::Write;
use std::path::{Path, PathBuf};

use pedant_core::check_config::CheckConfig;
use pedant_core::lint::discover_workspace_root;
use pedant_core::project::{ProjectContext, check_project};

use super::AnalysisAccumulator;
use super::metadata::load_cargo_metadata_if_needed;

#[derive(Debug, thiserror::Error)]
#[error("failed to discover workspace root for {file}: {source}")]
pub(super) struct WorkspaceDiscoveryError {
    file: Box<Path>,
    #[source]
    source: Box<pedant_core::lint::LintError>,
}

/// The workspace root of the first requested file that has one.
///
/// A bare relative path such as `src` walks up to the empty path, which names
/// the current directory but which no child process can start in, so that
/// root is answered as `.`.
pub(super) fn discover_requested_workspace_root(
    files: &[String],
) -> Result<Option<PathBuf>, WorkspaceDiscoveryError> {
    files.iter().try_fold(None, |root, file| {
        discover_workspace_root(Path::new(file.as_str()))
            .map(|candidate| root.or(candidate.map(usable_directory)))
            .map_err(|source| WorkspaceDiscoveryError {
                file: PathBuf::from(file).into_boxed_path(),
                source: Box::new(source),
            })
    })
}

/// `directory`, or `.` when it is the empty path.
fn usable_directory(directory: PathBuf) -> PathBuf {
    match directory.as_os_str().is_empty() {
        true => PathBuf::from("."),
        false => directory,
    }
}

/// Run whole-workspace structural checks and merge their violations into `acc`.
/// The workspace root is discovered from the analyzed files, falling back to the
/// current directory.
pub(crate) fn run_project_checks(
    files: &[String],
    config: &CheckConfig,
    acc: &mut AnalysisAccumulator,
    stderr: &mut impl Write,
) {
    let workspace_root = match discover_requested_workspace_root(files) {
        Ok(Some(root)) => root,
        Ok(None) => PathBuf::from("."),
        Err(error) => {
            crate::report_error(stderr, format_args!("error: {error}"));
            acc.had_error = true;
            return;
        }
    };
    let metadata = load_cargo_metadata_if_needed(config, &workspace_root, stderr);
    let ctx = ProjectContext {
        rust_files: files,
        workspace_root: &workspace_root,
        metadata: metadata.as_ref(),
        file_shapes: &acc.file_shapes,
    };
    check_project(&ctx, config, &mut acc.violations);
}
