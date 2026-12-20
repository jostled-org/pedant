//! The exact message of each check whose judge serves more than one language,
//! and the silence of each one that is switched off.
//!
//! The strings were copied from the output of the build before the judges were
//! shared. They are stated here, never regenerated, so a judge that changes a
//! Rust or script message, or the order of two findings, fails.

use pedant_core::check_config::CheckConfig;
use pedant_core::lint::lint_str;
use pedant_core::violation::Violation;

/// One source per message, so a missing or an extra finding shows as well.
/// `deep_if` gives two findings one position, and a closure past the depth
/// limit gives none.
const RUST: &str = "\
fn depth(a: bool) {
    for _ in 0..1 {
        while a {
            loop {
                each(|| call());
            }
        }
    }
}
fn nested_if(a: bool) {
    if a {
        if b() {
            c();
        }
    }
}
fn if_in_match(a: bool) {
    match a {
        true => {
            if b() {
                c();
            }
        }
        false => {}
    }
}
fn nested_match(a: bool) {
    match a {
        true => match b() {
            _ => c(),
        },
        false => {}
    }
}
fn match_in_if(a: bool) {
    if a {
        match b() {
            _ => c(),
        }
    }
}
fn chain(a: u8) {
    if a == 1 {
        c();
    } else if a == 2 {
        c();
    } else {
        c();
    }
}
fn deep_if(a: bool) {
    for _ in 0..1 {
        if a {
            if b() {
                c();
            }
        }
    }
}
struct Left;
struct Right;
";

/// A finding's line, code, and message.
type Stated<'a> = (usize, &'a str, &'a str);

/// A check's code and the switch that turns it on.
type Switch = (&'static str, fn(&mut CheckConfig) -> &mut bool);

fn stated(violations: &[Violation]) -> Vec<Stated<'_>> {
    violations
        .iter()
        .map(|violation| {
            (
                violation.line,
                violation.violation_type.code(),
                &*violation.message,
            )
        })
        .collect()
}

/// Every finding is exactly `expected`, and each switch takes away the
/// findings of its own check and no other.
fn assert_stated(
    config: &CheckConfig,
    switches: &[Switch],
    expected: &[Stated],
    judge: impl Fn(&CheckConfig) -> Vec<Violation>,
) {
    assert_eq!(stated(&judge(config)), expected);
    let mut config = config.clone();
    for (code, switch) in switches {
        *switch(&mut config) = false;
        let found = judge(&config);
        *switch(&mut config) = true;
        let rest: Vec<Stated> = expected
            .iter()
            .copied()
            .filter(|(_, found, _)| found != code)
            .collect();
        assert_ne!(rest, expected, "no finding shows `{code}`");
        assert_eq!(stated(&found), rest, "{code}");
    }
}

const RUST_SWITCHES: &[Switch] = &[
    ("nested-if", |config| &mut config.check_nested_if),
    ("if-in-match", |config| &mut config.check_if_in_match),
    ("nested-match", |config| &mut config.check_nested_match),
    ("match-in-if", |config| &mut config.check_match_in_if),
    ("else-chain", |config| &mut config.check_else_chain),
    ("forbidden-else", |config| &mut config.forbid_else),
    ("long-function-body", |config| {
        &mut config.check_long_function_body
    }),
    ("large-source-file", |config| {
        &mut config.check_large_source_file
    }),
    ("mixed-concerns", |config| &mut config.check_mixed_concerns),
];

const RUST_FINDINGS: &[Stated<'static>] = &[
    (4, "max-depth", "nesting depth 3 exceeds limit of 2"),
    (
        12,
        "nested-if",
        "if nested inside if, consider combining conditions",
    ),
    (
        20,
        "if-in-match",
        "if inside match arm, consider match guard",
    ),
    (
        29,
        "nested-match",
        "nested match expression, consider tuple matching",
    ),
    (37, "match-in-if", "match inside if, consider restructuring"),
    (
        43,
        "else-chain",
        "if/else chain has 3 branches, consider match",
    ),
    (
        45,
        "forbidden-else",
        "use match or early return instead of else",
    ),
    (
        47,
        "forbidden-else",
        "use match or early return instead of else",
    ),
    (54, "max-depth", "nesting depth 3 exceeds limit of 2"),
    (
        54,
        "nested-if",
        "if nested inside if, consider combining conditions",
    ),
    (
        17,
        "long-function-body",
        "`if_in_match` body spans 10 lines (limit: 9), extract cohesive sections into helpers",
    ),
    (
        1,
        "large-source-file",
        "file has 61 lines (exceeds warning threshold of 60), split it into focused modules",
    ),
    (
        1,
        "mixed-concerns",
        "disconnected type groups: {Left}, {Right}",
    ),
];

pub(crate) fn rust_messages_match_the_golden() {
    let config = CheckConfig {
        max_depth: 2,
        forbid_else: true,
        check_long_function_body: true,
        max_function_body_lines: 9,
        check_mixed_concerns: true,
        check_large_source_file: true,
        source_file_warn_lines: 60,
        ..CheckConfig::default()
    };
    assert_stated(&config, RUST_SWITCHES, RUST_FINDINGS, |config| {
        lint_str(RUST, config)
            .expect("the source parses")
            .violations
            .into()
    });
}

#[cfg(feature = "script-checks")]
pub(crate) use script::script_messages_match_the_golden;

#[cfg(feature = "script-checks")]
mod script {
    use pedant_core::check_config::CheckConfig;
    use pedant_core::ir::script::ScriptDialect;
    use pedant_core::lint::analyze_script;
    use pedant_core::violation::{Violation, ViolationType};

    use super::{Stated, Switch, assert_stated};

    const SCRIPT: &str = "\
function wide(a, b, c) {
  a();
  b();
}
class Busy {
  m() { return this.inner.m(); }
  n() { return 1; }
  o() { return 2; }
}
function chain(a) {
  if (a === 1) {
    if (b) {
      c();
    }
  } else if (a === 2) {
    c();
  } else {
    c();
  }
}
";

    const SWITCHES: &[Switch] = &[
        ("nested-if", |config| &mut config.check_nested_if),
        ("else-chain", |config| &mut config.check_else_chain),
        ("forbidden-else", |config| &mut config.forbid_else),
        ("high-param-count", |config| {
            &mut config.check_high_param_count
        }),
        ("long-function-body", |config| {
            &mut config.check_long_function_body
        }),
        ("high-method-count", |config| {
            &mut config.check_high_method_count
        }),
        ("large-source-file", |config| {
            &mut config.check_large_source_file
        }),
    ];

    /// Every finding in the script. `methods` is the one that counts methods.
    fn findings(methods: &str) -> [Stated<'_>; 10] {
        [
            (
                1,
                "high-param-count",
                "`wide` has 3 parameters (limit: 2), group them into an options object",
            ),
            (
                1,
                "long-function-body",
                "`wide` body spans 4 lines (limit: 3), extract cohesive sections into helpers",
            ),
            (
                1,
                "large-source-file",
                "file has 20 lines (exceeds warning threshold of 10), split it into focused modules",
            ),
            (5, "high-method-count", methods),
            (
                10,
                "long-function-body",
                "`chain` body spans 11 lines (limit: 3), extract cohesive sections into helpers",
            ),
            (
                11,
                "else-chain",
                "if/else chain has 3 branches, consider a switch or a lookup object",
            ),
            (12, "max-depth", "nesting depth 2 exceeds limit of 1"),
            (
                12,
                "nested-if",
                "if nested inside if, consider combining conditions",
            ),
            (15, "forbidden-else", "use an early return instead of else"),
            (17, "forbidden-else", "use an early return instead of else"),
        ]
    }

    fn judge(config: &CheckConfig) -> Vec<Violation> {
        analyze_script("wide.ts", SCRIPT, ScriptDialect::TypeScript, config)
            .expect("the source parses")
            .into()
    }

    pub(crate) fn script_messages_match_the_golden() {
        let mut config = CheckConfig {
            max_depth: 1,
            forbid_else: true,
            check_high_param_count: true,
            max_params: 2,
            check_long_function_body: true,
            max_function_body_lines: 3,
            check_high_method_count: true,
            max_methods: 1,
            check_large_source_file: true,
            source_file_warn_lines: 10,
            ..CheckConfig::default()
        };
        for (count_forwarders, methods) in [
            (
                false,
                "`Busy` has 2 methods (limit: 1), split its responsibilities into focused classes",
            ),
            (
                true,
                "`Busy` has 3 methods (limit: 1), split its responsibilities into focused classes",
            ),
        ] {
            config.count_forwarders = count_forwarders;
            assert_stated(&config, SWITCHES, &findings(methods), judge);
        }
        let names: Vec<Box<str>> = judge(&config)
            .into_iter()
            .filter_map(|violation| match violation.violation_type {
                ViolationType::HighMethodCount { type_name } => Some(type_name),
                _ => None,
            })
            .collect();
        assert_eq!(names, [Box::from("Busy")]);
    }
}
