//! A build that judges scripts and not Kotlin.

use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze_source_style;

pub(crate) fn kotlin_path_has_no_style_without_kotlin_checks() {
    let config = CheckConfig::default();
    let kotlin = "fun f() { if (a) { if (b) c() } }\n";
    for path in ["a.kt", "build.gradle.kts"] {
        assert!(
            analyze_source_style(path, kotlin, &config).is_none(),
            "{path}"
        );
    }
    let script = "function f() { if (a) { if (b) c(); } }\n";
    assert!(analyze_source_style("a.ts", script, &config).is_some());
}
