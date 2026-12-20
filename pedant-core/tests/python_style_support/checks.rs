//! What the checks shared with other languages report on Python source.

use pedant_core::check_config::CheckConfig;
use pedant_core::ir::python::PythonParseError;
use pedant_core::lint::{SourceStyleError, analyze_python, analyze_source_style};

use crate::source_style::{Row, assert_rows, judged, stated, strict};

const CONTROL_FLOW: &[Row] = &[
    (
        "def f():\n    for a in b:\n        while c:\n            try: d()\n            finally: e()\n",
        Some((4, 13, "max-depth", "nesting depth 3 exceeds limit of 2")),
    ),
    (
        "def f():\n    for a in b:\n        match c:\n            case 1:\n                while e: g()\n",
        Some((5, 17, "max-depth", "nesting depth 3 exceeds limit of 2")),
    ),
    // Neither a lambda, a comprehension, a `with`, nor a nested `def` adds a
    // level.
    (
        "def f():\n    for a in b:\n        with c:\n            def g():\n                while d: e(lambda: [x for x in y if x])\n",
        None,
    ),
    (
        "def f():\n    if a:\n        if b:\n            c()\n",
        Some((
            3,
            9,
            "nested-if",
            "if nested inside if, consider combining conditions",
        )),
    ),
    (
        "def f():\n    if a:\n        b()\n    elif c:\n        if d: e()\n",
        Some((
            5,
            9,
            "nested-if",
            "if nested inside if, consider combining conditions",
        )),
    ),
    (
        "def f():\n    if a:\n        b()\n    if c:\n        d()\n",
        None,
    ),
    (
        "def f():\n    match a:\n        case 1:\n            if b:\n                c()\n",
        Some((
            4,
            13,
            "if-in-match",
            "if inside case, consider a guard condition",
        )),
    ),
    (
        "def f():\n    match a:\n        case 1 if b:\n            c()\n",
        None,
    ),
    (
        "def f():\n    match a:\n        case 1:\n            match b:\n                case 2: c()\n",
        Some((
            4,
            13,
            "nested-match",
            "nested match statement, consider one match on a tuple",
        )),
    ),
    (
        "def f():\n    if a:\n        match b:\n            case 1:\n                c()\n",
        Some((
            3,
            9,
            "match-in-if",
            "match inside if, consider restructuring",
        )),
    ),
    // A conditional expression is no branch.
    ("def f():\n    if a:\n        b = c if d else e\n", None),
];

const SIZE: &[Row] = &[
    (
        "def f(a, b, *c):\n    pass\n",
        Some((
            1,
            1,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a dataclass or keyword-only parameters",
        )),
    ),
    (
        "def f(a, /, b=1, *, c: int, **d):\n    pass\n",
        Some((
            1,
            1,
            "high-param-count",
            "`f` has 4 parameters (limit: 2), group them into a dataclass or keyword-only parameters",
        )),
    ),
    // `self` and `cls` are not parameters to group. A static method has none.
    (
        "class A:\n    def f(self, a, b):\n        pass\n    @classmethod\n    def g(cls, a, b):\n        pass\n",
        None,
    ),
    (
        "class A:\n    @staticmethod\n    def f(a, b, c):\n        pass\n",
        Some((
            3,
            5,
            "high-param-count",
            "`f` has 3 parameters (limit: 2), group them into a dataclass or keyword-only parameters",
        )),
    ),
    // A function in a function is no method.
    (
        "def f():\n    def g(a, b, c):\n        pass\n",
        Some((
            2,
            5,
            "high-param-count",
            "`g` has 3 parameters (limit: 2), group them into a dataclass or keyword-only parameters",
        )),
    ),
    // An `@overload` signature is no function.
    (
        "from typing import overload\n@overload\ndef f(a, b, c): ...\n@typing.overload\ndef f(a, b, c, d): ...\n",
        None,
    ),
    (
        "def f():\n    a()\n    b()\n    c()\n    d()\n    e()\n",
        Some((
            1,
            1,
            "long-function-body",
            "`f` body spans 5 lines (limit: 4), extract cohesive sections into helpers",
        )),
    ),
    // A docstring is not the body.
    (
        "def f():\n    \"\"\"Say what\n    f does.\n    \"\"\"\n    a()\n    b()\n",
        None,
    ),
    (
        "a = 1\n\n\n\n\n\n\n\n\n\n\n\n\nb = 2\n",
        Some((
            1,
            1,
            "large-source-file",
            "file has 14 lines (exceeds denial threshold of 14), split it into focused modules",
        )),
    ),
    (
        "\nclass C:\n    def a(self): pass\n    def b(self): pass\n    def c(self): pass\n",
        Some((
            2,
            1,
            "high-method-count",
            "`C` has 3 methods (limit: 2), split its responsibilities into focused classes",
        )),
    ),
    // A property's getter and setter are one name, and a dunder method or an
    // override fills a protocol.
    (
        "class C:\n    @property\n    def a(self): pass\n    @a.setter\n    def a(self, v): pass\n    def b(self): pass\n    def __eq__(self, o): pass\n    @override\n    def c(self): pass\n    @typing.overload\n    def d(self): ...\n",
        None,
    ),
    // Classes that share nothing are the module's to group.
    ("class A:\n    pass\nclass B:\n    pass\n", None),
];

#[test]
fn shared_checks_judge_python() {
    assert_rows("a.py", CONTROL_FLOW, &strict());
    assert_rows("a.py", SIZE, &strict());
}

#[test]
fn python_else_chains_and_bans_name_match() {
    let source = "def f():\n    if a:\n        pass\n    elif b:\n        pass\n    else:\n        pass\n    if a:\n        pass\n    else:\n        pass\n    for x in y:\n        pass\n    else:\n        pass\n    try:\n        pass\n    except E:\n        pass\n    else:\n        pass\n    while x:\n        pass\n    else:\n        pass\n    v = a if b else c\n";
    let ban = "use match or early return instead of else";
    assert_eq!(
        stated(&judged("a.py", source, &strict()).violations),
        [
            (
                1,
                1,
                "long-function-body",
                "`f` body spans 25 lines (limit: 4), extract cohesive sections into helpers"
            ),
            (
                1,
                1,
                "large-source-file",
                "file has 26 lines (exceeds denial threshold of 14), split it into focused modules"
            ),
            (
                2,
                5,
                "else-chain",
                "if/else chain has 3 branches, consider `match` or a lookup `dict`"
            ),
            (6, 5, "forbidden-else", ban),
            (10, 5, "forbidden-else", ban),
        ]
    );
}

/// What stands where the third of three methods does, and whether it only
/// forwards.
const FORWARDERS: &[(&str, bool)] = &[
    ("def c(self, a): return self.x.c(a)", true),
    ("def c(this): this.x.c()", true),
    ("async def c(self): return await self.x.c()", true),
    ("def c(self): return x.c()", false),
    ("def c(self): return self.c()", false),
    ("def c(self): return self.x.c() + 1", false),
    (
        "def c(self):\n        self.x.c()\n        self.x.d()",
        false,
    ),
];

#[test]
fn python_forwarders_count_when_configured() {
    for (method, forwards) in FORWARDERS {
        let source =
            format!("class S:\n    def a(self): pass\n    def b(self): pass\n    {method}\n");
        for count_forwarders in [false, true] {
            let config = CheckConfig {
                count_forwarders,
                ..strict()
            };
            let found = judged("a.py", &source, &config).violations;
            let counted = count_forwarders || !forwards;
            assert_eq!(found.len(), usize::from(counted), "{method}");
        }
    }
}

const NESTED_IF: &str = "def f():\n    if a:\n        if b:\n            pass\n";

#[test]
fn source_style_judges_python_by_its_path() {
    let config = CheckConfig::default();
    for path in ["src/a.py", "setup.py"] {
        let found = judged(path, NESTED_IF, &config).violations;
        assert_eq!(found[0].violation_type.code(), "nested-if", "{path}");
        assert_eq!(&*found[0].file_path, path);
    }
    let script = format!("#!/usr/bin/env python3\n{NESTED_IF}");
    assert_eq!(judged("run", &script, &config).violations.len(), 1);
    let direct = analyze_python("a.py", NESTED_IF, &config).expect("the source parses");
    assert_eq!(direct.len(), 1);
}

#[test]
fn refused_python_source_returns_no_violations() {
    let source = format!("{NESTED_IF}def g(:\n");
    let refused = analyze_source_style("a.py", &source, &CheckConfig::default())
        .expect("Python has style")
        .expect_err("the source does not parse");
    assert!(matches!(
        refused,
        SourceStyleError::Python(PythonParseError::Syntax { .. })
    ));
    assert_eq!(refused.to_string(), "Python syntax error at 5:7");
}

#[test]
fn python_style_parses_once() {
    crate::source_style::assert_one_parse("python");
}
