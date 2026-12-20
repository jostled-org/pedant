//! One entry judges scripts, components, and Kotlin, and the entry it replaced
//! keeps its own answers.

use pedant_core::check_config::CheckConfig;
use pedant_core::lint::{SourceStyleError, analyze_source_style};

const SCRIPT: &str = "function f() { if (a) { if (b) c(); } }\n";

pub(crate) fn source_style_chooses_by_path() {
    let config = CheckConfig::default();
    let component = format!("<script>\n{SCRIPT}</script>\n");
    let kotlin = "fun f() { if (a) { if (b) c() } }\n";
    for (path, source) in [
        ("a.ts", SCRIPT),
        ("a.js", SCRIPT),
        ("A.svelte", component.as_str()),
        ("a.kt", kotlin),
    ] {
        let judged = analyze_source_style(path, source, &config)
            .unwrap_or_else(|| panic!("{path} has style"))
            .unwrap_or_else(|error| panic!("{path}: {error}"));
        let codes: Vec<_> = judged
            .violations
            .iter()
            .map(|v| v.violation_type.code())
            .collect();
        assert_eq!(codes, ["nested-if"], "{path}");
    }
    let refused = analyze_source_style("a.ts", "function (\n", &config)
        .expect("a script has style")
        .expect_err("the source does not parse");
    assert!(matches!(refused, SourceStyleError::Script(_)));
    assert!(
        refused
            .to_string()
            .starts_with("TypeScript syntax error at 1:")
    );
}

#[expect(deprecated, reason = "proves the forwarder keeps its answers")]
pub(crate) fn the_deprecated_entry_judges_scripts_alone() {
    use pedant_core::lint::analyze_script_style;

    let config = CheckConfig::default();
    assert!(analyze_script_style("a.kt", "fun f() {}\n", &config).is_none());
    assert!(analyze_script_style("a.rs", "fn f() {}\n", &config).is_none());
    let judged = analyze_script_style("a.ts", SCRIPT, &config)
        .expect("a script has style")
        .expect("the source parses");
    assert_eq!(judged.len(), 1);
}
