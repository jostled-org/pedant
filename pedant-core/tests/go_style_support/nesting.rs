//! How long a Go pass takes on a deeply nested or a wide source.

use crate::source_style::{SIZE, configured, timed};

const EVERY_SITE: &str = "max_depth = 100000\ncheck_nested_if = false\ncheck_discarded_error = true\ncheck_unstoppable_goroutine = true\ncheck_library_panic = true\ncheck_stored_context = true\n";

#[test]
fn hostile_go_sources_read_in_bounded_time() {
    let config = configured(EVERY_SITE);
    let nested = [
        ("if x { ", "g()", " }", 0),
        ("if x { } else ", "{ }", "", 1),
        ("for { ", "return", " }", 0),
        ("switch x { case 1: ", "g()", " }", 0),
        ("{ ", "_ = g()", " }", 1),
        ("{ ", "os.Remove(x)", " }", 1),
        ("go func() { for { ", "", " } }()", SIZE),
        ("panic(", "x", ")", SIZE),
        ("x := func() { ", "panic(x)", " }", 1),
    ];
    for (open, innermost, close, count) in nested {
        let source = format!(
            "package a\nimport \"os\"\nfunc f() {{ {}{innermost}{} }}\n",
            open.repeat(SIZE),
            close.repeat(SIZE)
        );
        let found = timed("a.go", &source, &config).violations;
        assert_eq!(found.len(), count, "{open}");
    }
    let wide = [
        ("func f() { for { } }\nfunc g() { go f() }\n", SIZE),
        ("func (s S) f() { s.x.f() }\n", 0),
        ("func h() { os := g(); os.Remove(x) }\n", 0),
        ("func h() { r := recover(); panic(r) }\n", 0),
        ("func h() { _ = r() }\n", SIZE),
        ("type S struct { ctx context.Context }\n", SIZE),
    ];
    for (unit, count) in wide {
        let source = format!(
            "package a\nimport (\n\"context\"\n\"os\"\n)\n{}",
            unit.repeat(SIZE)
        );
        let found = timed("a.go", &source, &config).violations;
        assert_eq!(found.len(), count, "{unit}");
    }
}
