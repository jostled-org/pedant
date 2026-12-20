//! The one entry, the configs the cases start from, and the shape of a
//! finding.

use std::time::{Duration, Instant};

use pedant_core::check_config::{CheckConfig, ConfigFile};
use pedant_core::lint::{SourceAnalysis, analyze_source_style};
use pedant_core::violation::Violation;

/// How many constructs hold one another, or sit side by side, in a hostile
/// source.
pub(crate) const SIZE: usize = 10_000;

/// Far above what one walk needs, and far below what a climb costs.
const LIMIT: Duration = Duration::from_secs(20);

/// Each finding's line, column, code, and message.
pub(crate) type Finding = (usize, usize, &'static str, &'static str);

/// A source, and the one finding it gives when it gives any.
pub(crate) type Row = (&'static str, Option<Finding>);

/// Every shared check on, each at a threshold one small source can pass.
pub(crate) fn strict() -> CheckConfig {
    CheckConfig {
        max_depth: 2,
        forbid_else: true,
        else_chain_threshold: 3,
        check_high_param_count: true,
        max_params: 2,
        check_long_function_body: true,
        max_function_body_lines: 4,
        check_high_method_count: true,
        max_methods: 2,
        check_large_source_file: true,
        source_file_warn_lines: 0,
        source_file_deny_lines: 14,
        check_mixed_concerns: true,
        ..CheckConfig::default()
    }
}

/// The config a `.pedant.toml` holding `toml` gives.
pub(crate) fn configured(toml: &str) -> CheckConfig {
    let file: ConfigFile = toml::from_str(toml).unwrap_or_else(|error| panic!("{error}: {toml}"));
    CheckConfig::from_config_file(&file)
}

/// What the style pass makes of `source` at `path`.
pub(crate) fn judged(path: &str, source: &str, config: &CheckConfig) -> SourceAnalysis {
    analyze_source_style(path, source, config)
        .unwrap_or_else(|| panic!("{path} has no style pass"))
        .unwrap_or_else(|error| panic!("{error}: {source}"))
}

/// What the style pass makes of `source` at `path`, within a fixed time.
pub(crate) fn timed(path: &str, source: &str, config: &CheckConfig) -> SourceAnalysis {
    let started = Instant::now();
    let analysis = judged(path, source, config);
    let elapsed = started.elapsed();
    let start: String = source.chars().take(60).collect();
    assert!(elapsed < LIMIT, "{start} took {elapsed:?}");
    analysis
}

/// Each finding's line, column, code, and message.
pub(crate) fn stated(violations: &[Violation]) -> Vec<(usize, usize, &str, &str)> {
    violations
        .iter()
        .map(|found| {
            let code = found.violation_type.code();
            (found.line, found.column, code, &*found.message)
        })
        .collect()
}

/// Judge `rows` at `path`, where each source gives one finding or none.
pub(crate) fn assert_rows(path: &str, rows: &[Row], config: &CheckConfig) {
    for (source, expected) in rows {
        let found = judged(path, source, config).violations;
        let expected: Vec<_> = expected.iter().copied().collect();
        assert_eq!(stated(&found), expected, "{source}");
    }
}

/// The switch of the check `code`, on.
pub(super) fn switch(code: &str) -> String {
    format!("check_{} = true\n", code.replace('-', "_"))
}
