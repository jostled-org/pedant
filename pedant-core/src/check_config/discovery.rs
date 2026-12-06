use std::fs;
use std::path::Path;

use super::file::ConfigFile;

/// Failure modes when loading `.pedant.toml`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Disk I/O failure reading the config file.
    #[error("failed to read config file: {0}")]
    Read(#[from] std::io::Error),
    /// TOML syntax or schema error in the config file.
    #[error("failed to parse config file: {0}")]
    Parse(#[from] toml::de::Error),
}

/// Read and deserialize a `.pedant.toml` from the given path.
pub fn load_config_file(path: &Path) -> Result<ConfigFile, ConfigError> {
    let content = fs::read_to_string(path)?;
    Ok(toml::from_str(&content)?)
}

/// Search `.pedant.toml` in the current directory, then the global config
/// ([`find_global_config_file`]).
pub fn find_config_file() -> Result<Option<std::path::PathBuf>, ConfigError> {
    let project_config = find_project_config_file()?;
    Ok(project_config.or_else(find_global_config_file))
}

fn find_project_config_file() -> Result<Option<std::path::PathBuf>, ConfigError> {
    let config_path = std::env::current_dir()?.join(".pedant.toml");
    Ok(config_path.exists().then_some(config_path))
}

/// The global `$XDG_CONFIG_HOME/pedant/config.toml`, when the user wrote one.
///
/// Separate from [`find_config_file`] because a caller that already knows its
/// project root resolves the project-local source itself and needs only the
/// global fallback, without re-deriving the XDG search this owns.
pub fn find_global_config_file() -> Option<std::path::PathBuf> {
    let config_dir = config_home()?;
    let config_path = config_dir.join("pedant").join("config.toml");
    config_path.exists().then_some(config_path)
}

/// The XDG config base: `$XDG_CONFIG_HOME`, or `$HOME/.config` when that
/// variable is unset, empty, or relative. The XDG Base Directory
/// specification makes a relative value invalid, to be ignored, and an empty
/// value is relative too.
fn config_home() -> Option<std::path::PathBuf> {
    match std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from) {
        Some(xdg) if xdg.is_absolute() => Some(xdg),
        _ => std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".config")),
    }
}
