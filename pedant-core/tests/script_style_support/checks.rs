//! Each script check fires on its pattern and stays quiet on the near miss
//! beside it, through the public entry `analyze_script`.
//!
//! Every row enables the one check it is about, so a row proves that check
//! and nothing a neighbour happens to report.

use std::path::Path;

use pedant_core::check_config::CheckConfig;
use pedant_core::ir::script::ScriptDialect;
use pedant_core::lint::analyze_script;

/// One check: how to switch it on, a source it fires on with the `(line,
/// column)` it fires at, and a near miss it must stay quiet on.
struct Row {
    code: &'static str,
    path: &'static str,
    enable: fn(&mut CheckConfig),
    fires: &'static str,
    at: (usize, usize),
    quiet: &'static str,
}

/// A config with every check off, so a row sees only the check it enables.
pub(crate) fn silent() -> CheckConfig {
    CheckConfig {
        max_depth: usize::MAX,
        check_nested_if: false,
        check_if_in_match: false,
        check_nested_match: false,
        check_match_in_if: false,
        check_else_chain: false,
        forbid_unsafe: false,
        check_item_visibility_policy: false,
        check_flat_module_family: false,
        check_feature_boundary: false,
        ..CheckConfig::default()
    }
}

/// The `(code, line, column)` of each violation `source` raises under `config`.
pub(crate) fn raised(
    source: &str,
    path: &str,
    config: &CheckConfig,
) -> Vec<(&'static str, usize, usize)> {
    let dialect = ScriptDialect::detect(Path::new(path), source).expect("a script path");
    analyze_script(path, source, dialect, config)
        .expect("the fixture parses")
        .iter()
        .map(|v| (v.violation_type.code(), v.line, v.column))
        .collect()
}

const ROWS: &[Row] = &[
    Row {
        code: "max-depth",
        path: "a.js",
        enable: |c| c.max_depth = 2,
        fires: "if (a) {\n  for (;;) {\n    try { go(); } catch {}\n  }\n}\n",
        at: (3, 5),
        quiet: "if (a) {\n  list.map((x) => {\n    while (x) { x--; }\n  });\n}\n",
    },
    Row {
        code: "max-depth",
        path: "a.ts",
        enable: |c| c.max_depth = 2,
        fires: "switch (k) {\n  case 1:\n    do {\n      if (z) {}\n    } while (k);\n}\n",
        at: (4, 7),
        quiet: "if (a) { go(); } else if (b) { if (c) {} }\n",
    },
    Row {
        code: "nested-if",
        path: "a.js",
        enable: |c| c.check_nested_if = true,
        fires: "if (a) {\n  for (const x of y) {\n    if (x) {}\n  }\n}\n",
        at: (3, 5),
        quiet: "if (a) {} else if (b) {}\nswitch (k) { case 1: if (c) {} }\n",
    },
    Row {
        code: "else-chain",
        path: "a.ts",
        enable: |c| c.check_else_chain = true,
        fires: "if (a) {} else if (b) {} else {}\n",
        at: (1, 1),
        quiet: "if (a) {} else {}\n",
    },
    Row {
        code: "forbidden-else",
        path: "a.tsx",
        enable: |c| c.forbid_else = true,
        fires: "if (a) { go(); } else { stop(); }\n",
        at: (1, 18),
        quiet: "if (a) { go(); return; }\nstop();\n",
    },
    Row {
        code: "high-param-count",
        path: "a.ts",
        enable: |c| c.check_high_param_count = true,
        fires: "const f = (a, b, c, d, e, g) => a;\n",
        at: (1, 11),
        quiet: "function f(this: T, a, b, c, d, e) {}\n",
    },
    Row {
        code: "long-function-body",
        path: "a.js",
        enable: |c| {
            c.check_long_function_body = true;
            c.max_function_body_lines = 3;
        },
        fires: "class C {\n  run() {\n    a();\n    b();\n  }\n}\n",
        at: (2, 3),
        quiet: "function run() {\n  a();\n}\n",
    },
    Row {
        code: "large-source-file",
        path: "a.js",
        enable: |c| {
            c.check_large_source_file = true;
            c.source_file_warn_lines = 3;
            c.source_file_deny_lines = 0;
        },
        fires: "a();\nb();\nc();\n",
        at: (1, 1),
        quiet: "a();\nb();\n",
    },
    Row {
        code: "high-method-count",
        path: "a.ts",
        enable: |c| {
            c.check_high_method_count = true;
            c.max_methods = 1;
        },
        fires: "class C {\n  a() { return 1; }\n  b() { return 2; }\n}\n",
        at: (1, 1),
        quiet: "class C {\n  a() { return 1; }\n  b() { return this.inner.b(); }\n}\n",
    },
    Row {
        code: "explicit-any",
        path: "a.ts",
        enable: |c| c.check_explicit_any = true,
        fires: "function f(x: any) {}\n",
        at: (1, 15),
        quiet: "function f(x: unknown) {}\nconst company = 'any';\n",
    },
    Row {
        code: "double-assertion",
        path: "a.ts",
        enable: |c| c.check_double_assertion = true,
        fires: "const v = (x as unknown) as Foo as Bar;\n",
        at: (1, 11),
        quiet: "const v = x as Foo;\nconst w = (x as Foo).bar as Baz;\n",
    },
    Row {
        code: "non-null-assertion",
        path: "a.ts",
        enable: |c| c.check_non_null_assertion = true,
        fires: "const n = map.get(k)!;\n",
        at: (1, 11),
        quiet: "const n = map.get(k) ?? 0;\nconst t = a !== b;\n",
    },
    Row {
        code: "ts-suppression",
        path: "a.ts",
        enable: |c| c.check_ts_suppression = true,
        fires: "const a = 1;\n  /// @ts-nocheck\n",
        at: (2, 3),
        quiet: "// @ts-expect-error: the fixture is wrong on purpose\n// mentions @ts-ignore in prose\n",
    },
    Row {
        code: "empty-catch",
        path: "a.js",
        enable: |c| c.check_empty_catch = true,
        fires: "try { a(); } catch (e) { /* ignore */ }\n",
        at: (1, 14),
        quiet: "try { a(); } catch (e) { report(e); }\ntry { a(); } finally {}\n",
    },
    Row {
        code: "dropped-error-cause",
        path: "a.ts",
        enable: |c| c.check_dropped_error_cause = true,
        fires: "try { a(); } catch {\n  throw new AppError('bad');\n}\n",
        at: (2, 3),
        quiet: "try { a(); } catch (e) {\n  throw new AppError('bad', { cause });\n  throw e;\n}\n",
    },
    Row {
        code: "async-foreach",
        path: "a.js",
        enable: |c| c.check_async_foreach = true,
        fires: "rows.forEach(async function (r) { await put(r); });\n",
        at: (1, 14),
        quiet: "await Promise.all(rows.map(async (r) => put(r)));\nrows.forEach((r) => put(r));\n",
    },
    Row {
        code: "async-promise-executor",
        path: "a.ts",
        enable: |c| c.check_async_promise_executor = true,
        fires: "const p = new Promise(async (ok) => ok(await f()));\n",
        at: (1, 11),
        quiet: "const p = new Promise((ok) => ok(1));\nconst q = new Other(async () => 1);\n",
    },
    Row {
        code: "json-clone",
        path: "a.js",
        enable: |c| c.check_json_clone = true,
        fires: "const c = JSON.parse(JSON.stringify(s));\n",
        at: (1, 11),
        quiet: "const c = structuredClone(s);\nconst d = JSON.parse(text);\nconst e = yaml.parse(JSON.stringify(s));\nconst f = JSON.parse(qs.stringify(s));\nconst g = a.JSON.parse(JSON.stringify(s));\n",
    },
    Row {
        code: "nested-ternary",
        path: "a.tsx",
        enable: |c| c.check_nested_ternary = true,
        fires: "const v = a ? (b ? 1 : 2) : c ? 3 : d ? 4 : 5;\n",
        at: (1, 11),
        quiet: "const v = a ? 1 : 2;\nconst w = (a ? 1 : 2) + (b ? 3 : 4);\n",
    },
    Row {
        code: "console-log",
        path: "a.js",
        enable: |c| c.check_console_log = true,
        fires: "function f() {\n  console.debug(state);\n}\n",
        at: (2, 3),
        quiet: "console.error('failed');\nlogger.log('x');\n",
    },
];

pub(crate) fn each_script_check_fires_on_its_pattern_and_not_on_the_near_miss() {
    for row in ROWS {
        let mut config = silent();
        (row.enable)(&mut config);
        assert_eq!(
            raised(row.fires, row.path, &config),
            [(row.code, row.at.0, row.at.1)],
            "{} must fire once on {:?}",
            row.code,
            row.fires
        );
        assert_eq!(
            raised(row.quiet, row.path, &config),
            [],
            "{} must stay quiet on {:?}",
            row.code,
            row.quiet
        );
    }
}

/// Each check pass reports in its own order; the entry reports in the
/// source's.
pub(crate) fn script_violations_come_back_in_source_order() {
    let mut config = silent();
    config.check_explicit_any = true;
    config.check_high_param_count = true;
    let source = "let a: any;\nfunction f(a, b, c, d, e, g) {}\n";
    assert_eq!(
        raised(source, "a.ts", &config),
        [("explicit-any", 1, 8), ("high-param-count", 2, 1)]
    );
}

/// `count_forwarders` puts a forwarder back into the method count.
pub(crate) fn forwarders_count_when_configured() {
    let mut config = silent();
    config.check_high_method_count = true;
    config.max_methods = 1;
    config.count_forwarders = true;
    let source = "class C {\n  a() { return 1; }\n  b() { return this.inner.b(); }\n}\n";
    assert_eq!(
        raised(source, "a.ts", &config),
        [("high-method-count", 1, 1)]
    );
}

/// Every new check is registered in the catalog under one category.
pub(crate) fn script_checks_are_in_the_catalog() {
    let codes = [
        "explicit-any",
        "double-assertion",
        "non-null-assertion",
        "ts-suppression",
        "empty-catch",
        "dropped-error-cause",
        "async-foreach",
        "async-promise-executor",
        "json-clone",
        "nested-ternary",
        "console-log",
    ];
    for code in codes {
        let info = pedant_core::ALL_CHECKS
            .iter()
            .find(|info| info.code == code)
            .unwrap_or_else(|| panic!("{code} is missing from the catalog"));
        assert_eq!(info.category, "script", "{code}");
        assert!(
            pedant_core::lookup_rationale(code).is_some(),
            "{code} has a rationale"
        );
    }
    assert_eq!(pedant_core::ALL_CHECKS.len(), 72);
}
