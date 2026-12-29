//! Only the workspace being verified may authorize a loss of coverage.
use std::path::Path;

use pedant_core::check_config::{SupplyChainConfig, load_config_file};

use super::error::{SupplyChainError, path_text};

pub(super) fn load_policy(root: &Path) -> Result<SupplyChainConfig, SupplyChainError> {
    let path = root.join(".pedant.toml");
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(SupplyChainConfig::default())
        }
        Err(source) => Err(SupplyChainError::ReadFile {
            path: path_text(&path),
            source,
        }),
        Ok(metadata) if metadata.is_file() => Ok(load_config_file(&path)?.supply_chain),
        Ok(_) => Err(SupplyChainError::NotFile(path_text(&path))),
    }
}
