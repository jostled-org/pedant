//! Each Bash check fires on its pattern and stays quiet on the near misses
//! beside it.

use crate::source_style::{SiteRow, assert_covers, assert_messages, assert_sites};

const HIDDEN: &[SiteRow] = &[
    (
        "hidden-failure",
        "a || true\nb || :\nc && d || true\nrm x | grep y || true\n{ a; b; } || true\nf() { g || true; }\n",
        &[
            (1, 1, "a"),
            (2, 1, "b"),
            (3, 1, "d"),
            (4, 1, "grep"),
            (5, 1, "{ a; b; }"),
            (6, 7, "g"),
        ],
    ),
    // A status that is no failure, a `:` that writes a file, and a `true` that
    // is no bare `true`.
    (
        "hidden-failure",
        "((n++)) || true\nlet n++ || true\nkill $p || true\nwait $p || true\nread -r -d '' x || true\nread -d \"\" x || :\nkill $p 2>/dev/null || true\na || : > file\na || true x\na || echo hi\na && true\n",
        &[],
    ),
];

const CD: &[SiteRow] = &[
    (
        "unchecked-cd",
        "cd foo\npushd \"$d\"\nf() {\n  cd \"$1\"\n}\n( cd x; y )\na && cd b\n! cd c\ncd -P d\ncd -\n",
        &[
            (1, 1, "cd foo"),
            (2, 1, "pushd \"$d\""),
            (4, 3, "cd \"$1\""),
            (6, 3, "cd x"),
            (7, 6, "cd b"),
            (8, 3, "cd c"),
            (9, 1, "cd -P d"),
            (10, 1, "cd -"),
        ],
    ),
    (
        "unchecked-cd",
        "cd foo || exit\ncd foo && make\ncd a && cd b || exit 1\nif cd x; then y; fi\nif a; then b; elif ! cd x; then c; fi\nwhile cd x; do y; done\nuntil cd x; do y; done\ncd ..\ncd ../..\ncd\ncd /\nx=$(cd d && pwd)\ncd x >/dev/null || return\npushd x || exit\n",
        &[],
    ),
    // A file that sets `errexit` stops at the failure itself.
    ("unchecked-cd", "set -e\ncd foo\n", &[]),
    ("unchecked-cd", "set -euo pipefail\ncd foo\n", &[]),
    ("unchecked-cd", "set -o errexit\ncd foo\n", &[]),
    ("unchecked-cd", "#!/bin/bash -e\ncd foo\n", &[]),
    ("unchecked-cd", "#!/bin/sh -xe\ncd foo\n", &[]),
    ("unchecked-cd", "set +e\ncd foo\n", &[(2, 1, "cd foo")]),
    // After `--`, `-e` is a positional parameter, not an option.
    ("unchecked-cd", "set -- -e\ncd foo\n", &[(2, 1, "cd foo")]),
    // A `set -e` the grammar could not read still sets `errexit`.
    (
        "unchecked-cd",
        "while read x; do\n  set -e\ndone <<< \"$a\" 3<<< \"$b\"\ncd foo\n",
        &[],
    ),
    (
        "unchecked-cd",
        "set -o pipefail\ncd foo\n",
        &[(2, 1, "cd foo")],
    ),
    (
        "unchecked-cd",
        "#!/usr/bin/env bash\ncd foo\n",
        &[(2, 1, "cd foo")],
    ),
];

#[test]
fn each_bash_check_fires_on_its_pattern() {
    assert_sites("a.sh", HIDDEN);
    assert_sites("a.sh", CD);
}

const MESSAGES: &[(&str, &str, &str)] = &[
    (
        "hidden-failure",
        "a || true\n",
        "`a` can fail for any reason and the script goes on, accept only the status you expect, test first, state both outcomes with `if`, log it, or let it fail",
    ),
    (
        "unchecked-cd",
        "cd foo\n",
        "`cd foo` can fail and leave the script in the wrong directory, add `|| exit` or `|| return`, use a subshell with `&&`, use the command's own directory option, or give absolute paths",
    ),
];

#[test]
fn each_bash_message_is_exact() {
    assert_messages("src/a.sh", MESSAGES);
    assert_covers("bash", MESSAGES);
}
