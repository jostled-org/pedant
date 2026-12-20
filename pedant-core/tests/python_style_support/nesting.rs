//! How long a Python pass takes on a deeply nested or a wide source.

use crate::source_style::{SIZE, configured, timed};

const EVERY_SITE: &str = "max_depth = 100000\ncheck_nested_if = false\ncheck_swallowed_exception = true\ncheck_generic_catch = true\ncheck_dropped_exception_cause = true\ncheck_blocking_in_async = true\ncheck_mutable_module_state = true\n";

/// Python nests by indentation, so each level is one more line.
fn nested(open: &str, innermost: &str, levels: usize) -> String {
    let mut source = String::from("import time\nA = []\nasync def f():\n");
    for level in 1..=levels {
        source.push_str(&" ".repeat(level));
        source.push_str(open);
        source.push('\n');
    }
    source.push_str(&" ".repeat(levels + 1));
    source.push_str(innermost);
    source.push('\n');
    source
}

/// Python allows no deeper indentation, so width carries the scale.
const DEEPEST: usize = 99;

#[test]
fn hostile_python_sources_read_in_bounded_time() {
    let config = configured(EVERY_SITE);
    let rows = [
        ("if a:", "pass", DEEPEST, 0),
        ("for a in b:", "raise X()", DEEPEST, 0),
        ("while a:", "time.sleep(1)", DEEPEST, 1),
        ("def g():", "A.append(1)", DEEPEST, 1),
        ("with a:", "time.sleep(1)", DEEPEST, 1),
    ];
    for (open, innermost, levels, count) in rows {
        let source = nested(open, innermost, levels);
        let found = timed("a.py", &source, &config).violations;
        assert_eq!(found.len(), count, "{open}");
    }
    let wide = [
        ("def g():\n    A.append(1)\n", 1),
        ("try:\n    a()\nexcept E:\n    raise X()\n", SIZE),
        ("async def h():\n    time.sleep(1)\n", SIZE),
        ("B = []\n", 0),
    ];
    for (unit, count) in wide {
        let source = format!("import time\nA = []\n{}", unit.repeat(SIZE));
        let found = timed("a.py", &source, &config).violations;
        assert_eq!(found.len(), count, "{unit}");
    }
    let calls = format!("async def f():\n    a{}\n", "(b)".repeat(SIZE));
    timed("a.py", &calls, &config);
    // Each call holds every call inside it, so reading an argument's text at
    // each level reads the source once per level.
    let inside = format!(
        "async def f():\n    {}x{}\n",
        "a.b(".repeat(SIZE),
        ")".repeat(SIZE)
    );
    timed("a.py", &inside, &config);
}
