//! Which script checks run: the defaults, `.pedant.toml`, and a path override.

use pedant_core::check_config::{CheckConfig, ConfigFile};

use crate::script_checks::raised;

/// One site of every new check, inside a depth the default limit allows.
const EVERY_PATTERN: &str = "\
// @ts-ignore
let a: any = (x as unknown) as Foo;
const b = y!.z;
try { run(); } catch (e) {}
try { run(); } catch (e) { throw new Error('x'); }
items.forEach(async (i) => { await g(i); });
new Promise(async (ok) => ok(1));
const c = JSON.parse(JSON.stringify(s));
const v = p ? q : r ? s : t;
console.log(v);
";

/// Each new check's switch, as `.pedant.toml` spells it.
const SWITCHES: &[&str] = &[
    "check_explicit_any",
    "check_double_assertion",
    "check_non_null_assertion",
    "check_ts_suppression",
    "check_empty_catch",
    "check_dropped_error_cause",
    "check_async_foreach",
    "check_async_promise_executor",
    "check_json_clone",
    "check_nested_ternary",
    "check_console_log",
];

/// The codes `config` raises on [`EVERY_PATTERN`], in source order.
fn codes(config: &CheckConfig, path: &str) -> Vec<&'static str> {
    raised(EVERY_PATTERN, path, config)
        .into_iter()
        .map(|(code, _, _)| code)
        .collect()
}

/// Parse a `.pedant.toml` body.
fn file(body: &str) -> ConfigFile {
    toml::from_str(body).expect("the fixture config parses")
}

pub(crate) fn new_script_checks_are_off_by_default() {
    assert_eq!(codes(&CheckConfig::default(), "a.ts"), [] as [&str; 0]);
}

pub(crate) fn reused_nesting_checks_keep_their_defaults_on_scripts() {
    let source = "if (a) {\n  if (b) {\n    for (;;) {\n      while (c) {}\n    }\n  }\n}\n";
    assert_eq!(
        raised(source, "a.js", &CheckConfig::default()),
        [("nested-if", 2, 3), ("max-depth", 4, 7)]
    );
}

pub(crate) fn config_file_switches_each_script_check_on() {
    let body: String = SWITCHES
        .iter()
        .map(|key| format!("{key} = true\n"))
        .collect();
    let config = CheckConfig::from_config_file(&file(&body));
    assert_eq!(
        codes(&config, "a.ts"),
        [
            "ts-suppression",
            "explicit-any",
            "double-assertion",
            "non-null-assertion",
            "empty-catch",
            "dropped-error-cause",
            "async-foreach",
            "async-promise-executor",
            "json-clone",
            "nested-ternary",
            "console-log",
        ]
    );
}

pub(crate) fn path_override_switches_a_script_check_off() {
    let body =
        "check_console_log = true\n\n[overrides.\"scripts/**\"]\ncheck_console_log = false\n";
    let config_file = file(body);
    let base = CheckConfig::from_config_file(&config_file);
    let kept = base
        .resolve_for_path("src/a.ts", Some(&config_file))
        .expect("no override disables src");
    let dropped = base
        .resolve_for_path("scripts/a.ts", Some(&config_file))
        .expect("the override keeps analysis on");
    assert_eq!(codes(&kept, "src/a.ts"), ["console-log"]);
    assert_eq!(codes(&dropped, "scripts/a.ts"), [] as [&str; 0]);
}
