use std::borrow::Cow;

use pedant_core::SemanticContext;
use pedant_core::check_config::{CheckConfig, ConfigFile};

use crate::config::ConfigArgs;

pub(crate) struct AnalysisContext<'a> {
    /// The file config's base with the caller's flags already laid over it.
    pub(crate) base_config: &'a CheckConfig,
    pub(crate) file_config: Option<&'a ConfigFile>,
    /// The caller's style flags, for a command that takes them.
    pub(crate) flags: Option<&'a ConfigArgs>,
    pub(crate) semantic: Option<&'a SemanticContext>,
    /// Whether a file in a language other than Rust gets the style pass. Only
    /// `check` reports violations, so only `check` asks for it, and no other
    /// command fails on a source the grammar cannot read.
    pub(crate) source_style: bool,
}

impl<'a> AnalysisContext<'a> {
    /// The config one file is judged by: the file config's override for its
    /// path over the base, then the caller's flags over both.
    ///
    /// `None` when an override disables analysis for the path. The base
    /// already carries the flags, so only a config an override rewrote takes
    /// them again.
    pub(crate) fn config_for_path(&self, path: &str) -> Option<Cow<'a, CheckConfig>> {
        match (
            self.base_config.resolve_for_path(path, self.file_config)?,
            self.flags,
        ) {
            (Cow::Owned(mut config), Some(flags)) => {
                flags.apply_to(&mut config);
                Some(Cow::Owned(config))
            }
            (config, _) => Some(config),
        }
    }
}
