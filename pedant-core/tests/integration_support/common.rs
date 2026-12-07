//! Configs the style cases start from.

use pedant_core::check_config::CheckConfig;

pub(crate) fn default_config() -> CheckConfig {
    CheckConfig::default()
}

pub(crate) fn permissive_config() -> CheckConfig {
    CheckConfig {
        max_depth: 10,
        forbid_unsafe: false,
        ..default_config()
    }
}
