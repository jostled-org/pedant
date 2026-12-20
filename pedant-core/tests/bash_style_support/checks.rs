//! What the checks shared with other languages report on Bash source, and
//! what a Bash file the grammar cannot read whole gives.

use pedant_core::check_config::CheckConfig;
use pedant_core::ir::LineRange;
use pedant_core::lint::analyze_bash;

use crate::source_style::{Row, assert_rows, configured, judged, stated, strict};

const CONTROL_FLOW: &[Row] = &[
    (
        "for a in b; do\n  while c; do\n    case $d in x) e ;; esac\n  done\ndone\n",
        Some((3, 5, "max-depth", "nesting depth 3 exceeds limit of 2")),
    ),
    (
        "until a; do\n  select x in y; do\n    for ((i=0;i<1;i++)); do z; done\n  done\ndone\n",
        Some((3, 5, "max-depth", "nesting depth 3 exceeds limit of 2")),
    ),
    // Neither a subshell, a brace group, a function, nor a command
    // substitution adds a level.
    (
        "for a in b; do\n  ( { f() { while c; do x=$(e); done; }; } )\ndone\n",
        None,
    ),
    (
        "if a; then\n  if b; then c; fi\nfi\n",
        Some((
            2,
            3,
            "nested-if",
            "if nested inside if, consider combining conditions",
        )),
    ),
    (
        "if a; then\n  b\nelif c; then\n  if d; then e; fi\nfi\n",
        Some((
            4,
            3,
            "nested-if",
            "if nested inside if, consider combining conditions",
        )),
    ),
    ("if a; then b; fi\nif c; then d; fi\n", None),
    // A `case` takes no guard, so an `if` in one has no other place, and the
    // match family stays quiet.
    ("case $a in\n  x) if b; then c; fi ;;\nesac\n", None),
    ("if a; then\n  case $b in x) c ;; esac\nfi\n", None),
    ("case $a in\n  x) case $b in y) c ;; esac ;;\nesac\n", None),
    ("[[ a ]] && b || c\n", None),
];

const SIZE: &[Row] = &[
    (
        "f() {\n  echo \"$1\" \"${3}\" \"${2:-x}\"\n}\n",
        Some((
            1,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), read named options with `getopts` instead",
        )),
    ),
    // Only a numbered parameter counts.
    ("f() { a \"$@\" \"$#\" \"$0\" \"$*\" \"$2\"; }\n", None),
    (
        "f() {\n  g() { a \"$3\"; }\n  b \"$1\"\n}\n",
        Some((
            2,
            3,
            "high-param-count",
            "`g` has 3 parameters (limit: 2), read named options with `getopts` instead",
        )),
    ),
    // A script's own parameters belong to no function.
    ("a \"$5\"\n", None),
    // Bash reads `$10` as `$1` and a `0`.
    ("f() { a \"$10\"; }\n", None),
    (
        "function g { a \"${9}\"; }\n",
        Some((
            1,
            1,
            "high-param-count",
            "`g` has 9 parameters (limit: 2), read named options with `getopts` instead",
        )),
    ),
    (
        "f() {\n  a\n  b\n  c\n}\n",
        Some((
            1,
            1,
            "long-function-body",
            "`f` body spans 5 lines (limit: 4), extract cohesive sections into helpers",
        )),
    ),
    ("f() {\n  a\n  b\n}\n", None),
    (
        "a=1\n\n\n\n\n\n\n\n\n\n\n\n\nb=2\n",
        Some((
            1,
            1,
            "large-source-file",
            "file has 14 lines (exceeds denial threshold of 14), split it into focused modules",
        )),
    ),
    // Bash has no methods, and a file of functions has no types to group.
    ("f() { a; }\ng() { a; }\nh() { a; }\n", None),
];

#[test]
fn shared_checks_judge_bash() {
    assert_rows("a.sh", CONTROL_FLOW, &strict());
    assert_rows("a.sh", SIZE, &strict());
}

#[test]
fn bash_else_chains_and_bans_name_case() {
    let source = "if a; then\n  b\nelif c; then\n  d\nelse\n  e\nfi\nif a; then\n  b\nelse\n  c\nfi\ncase $a in\n  *) b ;;\nesac\n";
    let ban = "use case or early return instead of else";
    assert_eq!(
        stated(&judged("a.sh", source, &strict()).violations),
        [
            (
                1,
                1,
                "else-chain",
                "if/else chain has 3 branches, consider `case` or an early return"
            ),
            (
                1,
                1,
                "large-source-file",
                "file has 15 lines (exceeds denial threshold of 14), split it into focused modules"
            ),
            (5, 1, "forbidden-else", ban),
            (10, 1, "forbidden-else", ban),
        ]
    );
}

const NESTED_IF: &str = "if a; then\n  if b; then c; fi\nfi\n";

#[test]
fn source_style_judges_bash_by_its_path() {
    let config = CheckConfig::default();
    for path in ["src/a.sh", "a.bash", "a.zsh"] {
        let found = judged(path, NESTED_IF, &config).violations;
        assert_eq!(found[0].violation_type.code(), "nested-if", "{path}");
        assert_eq!(&*found[0].file_path, path);
    }
    for shebang in ["#!/bin/bash", "#!/usr/bin/env bash", "#!/bin/sh"] {
        let script = format!("{shebang}\n{NESTED_IF}");
        let found = judged("run", &script, &config).violations;
        assert_eq!(found.len(), 1, "{shebang}");
    }
    let direct = analyze_bash("a.sh", NESTED_IF, &config);
    assert_eq!(direct.violations.len(), 1);
}

/// Two numbered here-strings on one loop: valid Bash that the grammar cannot
/// read.
const UNREAD: &str = "while read x; do\n  if y; then\n    if z; then w; fi\n  fi\n  cd q\ndone <<< \"$a\" 3<<< \"$b\"\n";

#[test]
fn unread_bash_statements_give_no_violations() {
    let config = configured("check_hidden_failure = true\ncheck_unchecked_cd = true\n");
    let source = format!("if a; then\n  if b; then c; fi\nfi\n{UNREAD}{UNREAD}d || true\n");
    let analysis = judged("a.sh", &source, &config);
    let found: Vec<_> = stated(&analysis.violations)
        .into_iter()
        .map(|(line, column, code, _)| (line, column, code))
        .collect();
    assert_eq!(found, [(2, 3, "nested-if"), (16, 1, "hidden-failure")]);
    assert_eq!(&*analysis.unread, [LineRange { first: 4, last: 15 }]);

    let apart = format!("{UNREAD}a\n{UNREAD}");
    let analysis = judged("a.sh", &apart, &config);
    assert_eq!(
        &*analysis.unread,
        [
            LineRange { first: 1, last: 6 },
            LineRange { first: 8, last: 13 }
        ]
    );
    assert!(analysis.violations.is_empty());
    assert_eq!(analysis.unread[0].to_string(), "1-6");
}

/// Bash refuses a closing word where a command belongs, but the grammar reads
/// it as a command of that name. A statement that holds one is not read whole,
/// and the statements beside it are.
#[test]
fn a_closing_word_in_command_position_is_unread() {
    let config = configured("check_unchecked_cd = true\n");
    for closer in ["fi", "done", "}", "then", "elif x", "else", "esac", "do"] {
        let source = format!("cd /tmp\n{closer}\n");
        let analysis = judged("a.sh", &source, &config);
        let codes: Vec<_> = stated(&analysis.violations)
            .into_iter()
            .map(|(line, _, code, _)| (line, code))
            .collect();
        assert_eq!(codes, [(1, "unchecked-cd")], "{closer}");
        assert_eq!(
            &*analysis.unread,
            [LineRange { first: 2, last: 2 }],
            "{closer}"
        );
    }
    let nested = "if a; then\n  cd b\n  done\nfi\n";
    let analysis = judged("a.sh", nested, &config);
    assert!(analysis.violations.is_empty());
    assert_eq!(&*analysis.unread, [LineRange { first: 1, last: 4 }]);
}

/// A lone `;;` leaves the parser with no program, so the tree's root is the
/// error and its children carry none.
#[test]
fn a_bash_tree_whose_root_is_an_error_is_unread_whole() {
    let analysis = judged("a.sh", ";;\n", &CheckConfig::default());
    assert_eq!(&*analysis.unread, [LineRange { first: 1, last: 1 }]);
}

#[test]
fn whole_bash_files_leave_nothing_unread() {
    let source = "f() {\n  a\n}\n";
    let analysis = judged("a.sh", source, &CheckConfig::default());
    assert!(analysis.unread.is_empty());
    assert_eq!(analysis.fn_fingerprints.len(), 1);
}

#[test]
fn bash_style_parses_once() {
    crate::source_style::assert_one_parse("bash");
}
