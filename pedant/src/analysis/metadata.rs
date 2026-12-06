//! The Cargo metadata the feature-boundary check reads.

use std::io::Write;
use std::path::Path;

use pedant_core::check_config::CheckConfig;
use pedant_core::project::CargoMetadata;

/// Why `cargo metadata` gave the feature-boundary check nothing to read.
#[derive(Debug, thiserror::Error)]
enum CargoMetadataError {
    #[error("it could not start: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("it exited with {0}")]
    Failed(std::process::ExitStatus),
    #[error("its output is not the expected JSON: {0}")]
    Parse(#[source] serde_json::Error),
}

/// Run `cargo metadata` for the feature-boundary check, but only when it is
/// enabled and has rules. A failure skips the check with a warning that says
/// why.
pub(super) fn load_cargo_metadata_if_needed(
    config: &CheckConfig,
    workspace_root: &Path,
    stderr: &mut impl Write,
) -> Option<CargoMetadata> {
    if !config.check_feature_boundary || config.feature_boundaries.is_empty() {
        return None;
    }
    match read_cargo_metadata(workspace_root) {
        Ok(metadata) => Some(metadata),
        Err(error) => {
            crate::report_error(
                stderr,
                format_args!(
                    "warning: feature-boundary: `cargo metadata` unavailable ({error}); skipping the check"
                ),
            );
            None
        }
    }
}

fn read_cargo_metadata(workspace_root: &Path) -> Result<CargoMetadata, CargoMetadataError> {
    let output = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .current_dir(workspace_root)
        .output()
        .map_err(CargoMetadataError::Spawn)?;
    match output.status.success() {
        true => serde_json::from_slice(&output.stdout).map_err(CargoMetadataError::Parse),
        false => Err(CargoMetadataError::Failed(output.status)),
    }
}
