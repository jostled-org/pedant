//! Which checks run on a Kotlin path: switches and path overrides.

use pedant_core::check_config::{CheckConfig, ConfigFile};
use pedant_core::lint::analyze_kotlin;

/// A source every shared check reports once, under [`EVERY_CHECK`].
const EVERY_SITE: &str = "\
class A { fun a() = 1; fun b() = 2 }
class B
fun f(a: Int, b: Int) {
  if (a) { if (b) c(); when (d) { 1 -> e() } }
  when (a) { 1 -> if (b) c(); 2 -> when (d) { 3 -> e() } }
  if (a) b() else c()
}
";

/// Each shared check's setting, with the code it reports. The last of the two
/// settings is the one that silences it.
const EVERY_CHECK: &[(&str, &str, &str)] = &[
    ("max-depth", "max_depth = 1", "max_depth = 9"),
    (
        "nested-if",
        "check_nested_if = true",
        "check_nested_if = false",
    ),
    (
        "if-in-match",
        "check_if_in_match = true",
        "check_if_in_match = false",
    ),
    (
        "nested-match",
        "check_nested_match = true",
        "check_nested_match = false",
    ),
    (
        "match-in-if",
        "check_match_in_if = true",
        "check_match_in_if = false",
    ),
    (
        "else-chain",
        "else_chain_threshold = 2\ncheck_else_chain = true",
        "check_else_chain = false",
    ),
    (
        "forbidden-else",
        "forbid_else = true",
        "forbid_else = false",
    ),
    (
        "high-param-count",
        "max_params = 1\ncheck_high_param_count = true",
        "check_high_param_count = false",
    ),
    (
        "long-function-body",
        "max_function_body_lines = 1\ncheck_long_function_body = true",
        "check_long_function_body = false",
    ),
    (
        "large-source-file",
        "source_file_deny_lines = 2\nsource_file_warn_lines = 0\ncheck_large_source_file = true",
        "check_large_source_file = false",
    ),
    (
        "high-method-count",
        "max_methods = 1\ncheck_high_method_count = true",
        "check_high_method_count = false",
    ),
    (
        "mixed-concerns",
        "check_mixed_concerns = true",
        "check_mixed_concerns = false",
    ),
];

/// The codes reported on `path` under a `.pedant.toml` holding `toml`, or
/// `None` when the config skips the path.
fn codes(path: &str, toml: &str) -> Option<Vec<&'static str>> {
    let file: ConfigFile = toml::from_str(toml).unwrap_or_else(|error| panic!("{error}: {toml}"));
    let base = CheckConfig::from_config_file(&file);
    let config = base.resolve_for_path(path, Some(&file))?;
    let found = analyze_kotlin(path, EVERY_SITE, &config).expect("the source parses");
    Some(found.iter().map(|v| v.violation_type.code()).collect())
}

pub(crate) fn a_disabled_path_skips_kotlin_style() {
    let disabled = "check_nested_if = true\n[overrides.\"gen/**\"]\nenabled = false\n";
    assert_eq!(codes("gen/A.kt", disabled), None);
    let judged = codes("src/A.kt", disabled).expect("no override disables src");
    assert!(judged.contains(&"nested-if"), "{judged:?}");
}

pub(crate) fn a_shared_switch_silences_its_check_on_kotlin() {
    for (silenced, _, off) in EVERY_CHECK {
        let toml: String = EVERY_CHECK
            .iter()
            .map(|(code, on, _)| match code == silenced {
                true => off,
                false => on,
            })
            .map(|setting| format!("{setting}\n"))
            .collect();
        let found = codes("A.kt", &toml).expect("no override disables the path");
        for (code, _, _) in EVERY_CHECK {
            assert_eq!(
                found.contains(code),
                code != silenced,
                "{code} under:\n{toml}"
            );
        }
    }
}

/// Each Kotlin check, as `.pedant.toml` spells its switch, and a source at
/// `src/A.kt` it reports.
const KOTLIN_CHECKS: &[(&str, &str)] = &[
    ("not-null-assertion", "val a = b!!\n"),
    (
        "swallowed-exception",
        "fun f() { try { a() } catch (e: E) {} }\n",
    ),
    (
        "dropped-exception-cause",
        "fun f() { try { a() } catch (e: E) { throw X() } }\n",
    ),
    (
        "generic-catch",
        "fun f() { try { a() } catch (e: Exception) { b() } }\n",
    ),
    (
        "swallowed-cancellation",
        "suspend fun f() { runCatching { a() } }\n",
    ),
    (
        "unstructured-coroutine",
        "fun f() { GlobalScope.launch { a() } }\n",
    ),
    ("run-blocking", "fun f() = runBlocking { a() }\n"),
    ("hardcoded-dispatcher", "val a = Dispatchers.IO\n"),
    ("exposed-mutable-state", "val a = mutableListOf(1)\n"),
    ("mutable-data-class", "data class A(var b: Int)\n"),
    ("lateinit-usage", "lateinit var a: A\n"),
    (
        "nested-scope-function",
        "fun f() { a.let { b.let { c() } } }\n",
    ),
    ("tuple-return", "fun a(): Pair<Int, Int> = b()\n"),
    ("extension-dump-file", "fun A.b() = 1\nfun A.c() = 2\n"),
];

/// What `analyze_kotlin` reports on `source` at `src/A.kt` under `file`.
fn kotlin_codes(source: &str, file: &ConfigFile) -> Vec<&'static str> {
    let base = CheckConfig::from_config_file(file);
    let config = base
        .resolve_for_path("src/A.kt", Some(file))
        .expect("no override disables the path");
    analyze_kotlin("src/A.kt", source, &config)
        .expect("the source parses")
        .iter()
        .map(|violation| violation.violation_type.code())
        .collect()
}

pub(crate) fn kotlin_checks_are_off_until_config_turns_each_on() {
    for (code, source) in KOTLIN_CHECKS {
        let switch = format!("check_{}", code.replace('-', "_"));
        let file = |toml: &str| -> ConfigFile {
            toml::from_str(toml).unwrap_or_else(|error| panic!("{error}: {toml}"))
        };
        assert_eq!(kotlin_codes(source, &file("")), [] as [&str; 0], "{code}");
        let untouched = analyze_kotlin("src/A.kt", source, &CheckConfig::default());
        assert_eq!(untouched.as_deref().map(<[_]>::len), Ok(0), "{code}");
        let on = format!("{switch} = true\n");
        assert_eq!(kotlin_codes(source, &file(&on)), [*code]);
        let overridden = format!("{on}[overrides.\"src/**\"]\n{switch} = false\n");
        assert_eq!(
            kotlin_codes(source, &file(&overridden)),
            [] as [&str; 0],
            "{code}"
        );
        let only_there = format!("[overrides.\"src/**\"]\n{switch} = true\n");
        assert_eq!(kotlin_codes(source, &file(&only_there)), [*code]);
    }
    let listed: Vec<_> = pedant_core::ALL_CHECKS
        .iter()
        .filter(|info| ["exceptions", "kotlin"].contains(&info.category))
        .map(|info| info.code)
        .collect();
    let covered: Vec<_> = KOTLIN_CHECKS.iter().map(|(code, _)| *code).collect();
    assert_eq!(listed, covered);
}
