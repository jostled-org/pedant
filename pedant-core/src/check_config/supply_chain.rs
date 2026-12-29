//! Exact declarations reviewed for incomplete Cargo dependency verification.
use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, de::Error};

/// Workspace-local verification policy.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SupplyChainConfig {
    /// Missing module declarations whose loss of coverage has been reviewed.
    #[serde(default, deserialize_with = "reviewed_rules")]
    pub missing_module: Box<[MissingModuleException]>,
}

/// One missing module for one target of an exact package version.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MissingModuleException {
    /// Published Cargo package name.
    #[serde(rename = "crate")]
    pub crate_name: Box<str>,
    /// Exact version, including any build metadata.
    pub version: Box<str>,
    /// Primary target kind (lib, bin or build-script).
    pub target_kind: Box<str>,
    /// Cargo target name.
    pub target: Box<str>,
    /// Package-relative source declaring the module.
    pub declared_in: Box<str>,
    /// Module identifier from the declaration.
    pub module: Box<str>,
    /// Package-relative lookup path reported by the resolver.
    pub attempted: Box<str>,
    /// Review rationale included in every matching report.
    pub reason: Box<str>,
}

fn reviewed_rules<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Box<[MissingModuleException]>, D::Error> {
    let rules = Box::<[MissingModuleException]>::deserialize(input)?;
    let mut seen = BTreeSet::new();
    for rule in &rules {
        let key: [&str; 7] = [
            &rule.crate_name,
            &rule.version,
            &rule.target_kind,
            &rule.target,
            &rule.declared_in,
            &rule.module,
            &rule.attempted,
        ];
        validate(rule, key).map_err(D::Error::custom)?;
        if !seen.insert(key) {
            return Err(D::Error::custom("duplicate missing-module exception"));
        }
    }
    Ok(rules)
}

fn validate(rule: &MissingModuleException, key: [&str; 7]) -> Result<(), &'static str> {
    if key
        .into_iter()
        .chain([rule.reason.as_ref()])
        .any(invalid_text)
    {
        return Err(
            "missing-module fields require nonempty text without padding or control characters",
        );
    }
    if key.iter().any(|value| value.contains(['*', '?', '[', ']'])) {
        return Err("missing-module selectors must be literal");
    }
    if semver::Version::parse(&rule.version).is_err() {
        return Err("missing-module version must be an exact SemVer");
    }
    if !matches!(rule.target_kind.as_ref(), "lib" | "bin" | "build-script") {
        return Err("missing-module target-kind must be lib, bin or build-script");
    }
    if !relative_path(&rule.declared_in) || !relative_path(&rule.attempted) {
        return Err("missing-module paths must be normalized and package-relative");
    }
    Ok(())
}

fn invalid_text(value: &str) -> bool {
    value.is_empty() || value.trim() != value || value.chars().any(char::is_control)
}

fn relative_path(value: &str) -> bool {
    !value.contains(['\\', ':']) && !value.split('/').any(|part| matches!(part, "" | "." | ".."))
}
