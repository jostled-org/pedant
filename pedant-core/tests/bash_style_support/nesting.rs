//! How long a Bash pass takes on a deeply nested or a wide source.

use crate::source_style::{SIZE, configured, timed};

const EVERY_SITE: &str = "max_depth = 100000\ncheck_nested_if = false\ncheck_hidden_failure = true\ncheck_unchecked_cd = true\n";

#[test]
fn hostile_bash_sources_read_in_bounded_time() {
    let config = configured(EVERY_SITE);
    let nested = [
        ("if x; then ", "g", "; fi", 0),
        ("if ", "cd x", "; then :; fi", 0),
        ("while x; do ", "cd a", "; done", 1),
        ("case x in a) ", "g || true", " ;; esac", 1),
        ("( ", "g", " )", 0),
        ("{ ", "g", "; }", 0),
        ("f() { ", "g \"$1\"", "; }", 0),
        ("x=$(", "g", ")", 0),
        ("a && ", "cd x", "", 1),
        ("a || ", "true", "", 1),
    ];
    for (open, innermost, close, count) in nested {
        let source = format!("{}{innermost}{}\n", open.repeat(SIZE), close.repeat(SIZE));
        let analysis = timed("a.sh", &source, &config);
        assert_eq!(analysis.violations.len(), count, "{open}");
        assert!(analysis.unread.is_empty(), "{open}");
    }
    let wide = [
        ("cd x\n", SIZE),
        ("a || true\n", SIZE),
        ("f() { a \"$1\"; }\n", 0),
        ("if a; then b; fi\n", 0),
        ("while read x; do y; done <<< \"$a\" 3<<< \"$b\"\na\n", 0),
    ];
    for (unit, count) in wide {
        let analysis = timed("a.sh", &unit.repeat(SIZE), &config);
        assert_eq!(analysis.violations.len(), count, "{unit}");
    }
}
