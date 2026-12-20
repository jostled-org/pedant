//! The rows for code built at runtime and for clock reads, in Go, Python, and
//! Bash, one source per cell.
//!
//! Every row runs in each configuration, so the text tier and the tree tier
//! must give one answer. A row only one tier can answer says so by its module.

use pedant_types::{Capability, FindingOrigin, Language};

use crate::language_probe::findings_for;

const DYNAMIC: Capability = Capability::DynamicCode;
const TIME: Capability = Capability::SystemTime;
const EXEC: Capability = Capability::ProcessExec;
const READ: Capability = Capability::FileRead;

/// A source line, and the capability and evidence of each finding the judged
/// capabilities give it.
type Row = (&'static str, Findings);

/// The capability and evidence of each finding one row expects.
type Findings = &'static [(Capability, &'static str)];

/// Assert each row reports exactly its findings of `judged`, in any order.
fn assert_rows(rows: &[Row], path: &str, language: Language, judged: &[Capability]) {
    for &(source, expected) in rows {
        let findings = findings_for(source, path, language);
        let mut actual: Vec<(Capability, &str)> = findings
            .iter()
            .filter(|finding| judged.contains(&finding.capability))
            .map(|finding| (finding.capability, &*finding.evidence))
            .collect();
        actual.sort_unstable();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(actual, expected, "{source:?} in {findings:?}");
    }
}

const PYTHON: &[Row] = &[
    ("eval(text)", &[(DYNAMIC, "eval")]),
    ("exec(text)", &[(DYNAMIC, "exec")]),
    ("compile(text, name, 'exec')", &[(DYNAMIC, "compile")]),
    ("builtins.exec(text)", &[(DYNAMIC, "exec")]),
    ("__import__(name)", &[(DYNAMIC, "__import__")]),
    (
        "importlib.import_module(name)",
        &[(DYNAMIC, "importlib.import_module")],
    ),
    (
        "importlib.import_module('a.' + name)",
        &[(DYNAMIC, "importlib.import_module")],
    ),
    (
        "importlib.import_module(f'a.{name}')",
        &[(DYNAMIC, "importlib.import_module")],
    ),
    ("runpy.run_path(path)", &[(DYNAMIC, "runpy.run_path")]),
    ("runpy.run_module(name)", &[(DYNAMIC, "runpy.run_module")]),
    (
        "types.FunctionType(code, {})",
        &[(DYNAMIC, "types.FunctionType")],
    ),
    ("types.CodeType(*parts)", &[(DYNAMIC, "types.CodeType")]),
    ("time.time()", &[(TIME, "time.time")]),
    ("time.time_ns()", &[(TIME, "time.time_ns")]),
    ("time.monotonic()", &[(TIME, "time.monotonic")]),
    ("time.monotonic_ns()", &[(TIME, "time.monotonic_ns")]),
    ("time.perf_counter()", &[(TIME, "time.perf_counter")]),
    ("time.perf_counter_ns()", &[(TIME, "time.perf_counter_ns")]),
    ("datetime.now()", &[(TIME, "datetime.now")]),
    ("datetime.utcnow()", &[(TIME, "datetime.utcnow")]),
    ("datetime.today()", &[(TIME, "datetime.today")]),
    ("date.today()", &[(TIME, "date.today")]),
    // Near misses: a method, a longer name, a literal module, a format.
    ("model.eval()", &[]),
    ("ast.literal_eval(text)", &[]),
    ("re.compile(pattern)", &[]),
    ("importlib.import_module('json')", &[]),
    ("importlib.import_module(name=\"json\")", &[]),
    (
        "importlib.import_module(name=other)",
        &[(DYNAMIC, "importlib.import_module")],
    ),
    ("importlib.import_module('.sub', __package__)", &[]),
    ("__import__(\"json\")", &[]),
    ("def compile(self): ...", &[]),
    ("import time", &[]),
    ("time.sleep(1)", &[]),
    ("datetime.fromtimestamp(0)", &[]),
];

#[test]
fn python_runtime_code_and_clock_rows_hold_in_every_tier() {
    assert_rows(PYTHON, "test.py", Language::Python, &[DYNAMIC, TIME]);
}

/// A row is a whole name: `urlopen(` is not `open(`. A method called `open`
/// still reads a file, as `Path.open` does.
#[test]
fn python_open_row_is_a_whole_name() {
    const ROWS: &[Row] = &[
        ("urlopen(address)", &[]),
        ("reopen(file)", &[]),
        ("open(file)", &[(READ, "open()")]),
        ("path.open()", &[(READ, "open()")]),
        ("urlopen(open(file))", &[(READ, "open()")]),
    ];
    assert_rows(ROWS, "test.py", Language::Python, &[READ]);
}

/// Names a `from` import binds, which only the tree tier follows.
#[cfg(feature = "ts-python")]
#[test]
fn python_calls_resolve_through_the_names_imports_bind() {
    const ENV: Capability = Capability::EnvAccess;
    const ROWS: &[Row] = &[
        (
            "from os import system\nsystem('ls')\n",
            &[(EXEC, "os.system")],
        ),
        (
            "from os import system as run\nrun('ls')\n",
            &[(EXEC, "os.system")],
        ),
        (
            "from os import environ\nkey = environ['A']\n",
            &[(ENV, "os.environ")],
        ),
        (
            "import os as o\no.environ.get('A')\n",
            &[(ENV, "os.environ")],
        ),
        ("from time import time\ntime()\n", &[(TIME, "time.time")]),
        (
            "from datetime import datetime as dt\ndt.now()\n",
            &[(TIME, "datetime.now")],
        ),
        (
            "import datetime as d\nd.datetime.now()\n",
            &[(TIME, "datetime.now")],
        ),
        (
            "from importlib import import_module\nimport_module(name)\n",
            &[(DYNAMIC, "importlib.import_module")],
        ),
        (
            "from importlib import import_module\nimport_module('json')\n",
            &[],
        ),
        // The name is another module's, or the file's own.
        ("from re import compile\ncompile(pattern)\n", &[]),
        ("def compile(a):\n    pass\ncompile(a)\n", &[]),
        ("@cached\ndef exec(a):\n    pass\nexec(a)\n", &[]),
        // A definition in a function hides the builtin in that function only.
        (
            "def f():\n    def exec(a):\n        pass\n    exec(a)\nexec(text)\n",
            &[(DYNAMIC, "exec")],
        ),
        (
            "def f():\n    def exec(a):\n        pass\n    def g():\n        exec(a)\n",
            &[],
        ),
        (
            "class A:\n    def compile(self):\n        compile(a, b, c)\n",
            &[(DYNAMIC, "compile")],
        ),
        // A bound name given, not read.
        ("from os import environ\nrun(environ=1)\n", &[]),
        ("from os import environ\nself.environ\n", &[]),
        // One call written as its row is one finding.
        ("import os\nos.system('ls')\n", &[(EXEC, "os.system")]),
    ];
    assert_rows(
        ROWS,
        "test.py",
        Language::Python,
        &[EXEC, ENV, TIME, DYNAMIC],
    );
}

/// A long attribute chain, and many reads of one bound name, cost what their
/// length costs.
#[cfg(feature = "ts-python")]
#[test]
fn python_names_resolve_in_bounded_time() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
    let chain = format!("import os\na{}\n", ".b".repeat(60_000));
    let reads = format!(
        "from os import environ\n{}",
        "environ['A']\n".repeat(60_000)
    );
    for source in [chain, reads] {
        let started = std::time::Instant::now();
        findings_for(&source, "test.py", Language::Python);
        let elapsed = started.elapsed();
        assert!(elapsed < LIMIT, "took {elapsed:?}");
    }
}

/// One Go file for each call, so the import binds the name the call uses.
#[test]
fn go_runtime_code_and_clock_rows_hold_in_every_tier() {
    const ROWS: &[Row] = &[
        ("import \"plugin\"", &[(DYNAMIC, "plugin")]),
        (
            "import \"github.com/traefik/yaegi/interp\"",
            &[(DYNAMIC, "github.com/traefik/yaegi/interp")],
        ),
        (
            "import \"github.com/dop251/goja\"",
            &[(DYNAMIC, "github.com/dop251/goja")],
        ),
        (
            "import \"github.com/robertkrimen/otto\"",
            &[(DYNAMIC, "github.com/robertkrimen/otto")],
        ),
        (
            "import lua \"github.com/yuin/gopher-lua\"",
            &[(DYNAMIC, "github.com/yuin/gopher-lua")],
        ),
        (
            "import \"go.starlark.net/starlark\"",
            &[(DYNAMIC, "go.starlark.net/starlark")],
        ),
        (
            "func f() { plugin.Open(path) }",
            &[(DYNAMIC, "plugin.Open")],
        ),
        ("func f() { time.Now() }", &[(TIME, "time.Now")]),
        ("func f() { time.Since(start) }", &[(TIME, "time.Since")]),
        ("func f() { time.Until(end) }", &[(TIME, "time.Until")]),
        ("import \"time\"", &[]),
        ("func f() { time.Sleep(time.Second) }", &[]),
        ("import \"example.com/plugins\"", &[]),
        // A row is a call: not the tail of a longer name, not a field, and not
        // text in a comment or a string.
        ("func f() { goplugin.Open(x) }", &[]),
        ("func f() { faketime.Now() }", &[]),
        ("func f() { s.time.Now() }", &[]),
        ("func f() {} // call plugin.Open(path) later", &[]),
        ("func f() { s := \"time.Now() // plugin.Open(\" }", &[]),
        (
            "func f() { s := `x\\` ; time.Now() }",
            &[(TIME, "time.Now")],
        ),
    ];
    let rows: Box<[(String, Findings)]> = ROWS
        .iter()
        .map(|&(line, expected)| (format!("package p\n\n{line}\n"), expected))
        .collect();
    for (source, expected) in &rows {
        let findings = findings_for(source, "test.go", Language::Go);
        let actual: Box<[(Capability, &str)]> = findings
            .iter()
            .filter(|finding| [DYNAMIC, TIME].contains(&finding.capability))
            .map(|finding| (finding.capability, &*finding.evidence))
            .collect();
        assert_eq!(&*actual, *expected, "{source:?}");
    }
}

/// A package of the same name that is not Go's own is no row, whether the
/// path or an alias gives the name.
#[test]
fn go_rows_name_go_own_packages() {
    const SOURCES: [&str; 3] = [
        "package p\n\nimport \"example.com/app/plugin\"\n\nfunc f() { plugin.Open(cfg) }\n",
        "package p\n\nimport time \"example.com/clock\"\n\nfunc f() { time.Now() }\n",
        "package p\n\nimport (\n\t\"fmt\"\n\tplugin \"example.com/x\"\n)\n\nfunc f() { plugin.Open(cfg) }\n",
    ];
    for source in SOURCES {
        let findings = findings_for(source, "test.go", Language::Go);
        assert!(
            findings
                .iter()
                .all(|finding| ![DYNAMIC, TIME].contains(&finding.capability)),
            "{source:?}: {findings:?}"
        );
    }
}

/// An import alias names the package for every row.
#[cfg(feature = "ts-go")]
#[test]
fn go_clock_rows_follow_an_import_alias() {
    let source = "package p\n\nimport clock \"time\"\n\nfunc f() { clock.Now() }\n";
    let findings = findings_for(source, "test.go", Language::Go);
    assert!(
        findings
            .iter()
            .any(|finding| finding.capability == TIME && &*finding.evidence == "time.Now"),
        "{findings:?}"
    );
}

const BASH: &[Row] = &[
    ("eval \"$text\"", &[(DYNAMIC, "eval"), (EXEC, "eval")]),
    (
        "curl -s https://a.b | bash",
        &[(DYNAMIC, "| bash"), (EXEC, "| bash")],
    ),
    (
        "curl -s https://a.b | sh -s -- --yes",
        &[(DYNAMIC, "| sh"), (EXEC, "| sh")],
    ),
    (
        "curl -s https://a.b | sudo -E bash -",
        &[(DYNAMIC, "| bash"), (EXEC, "| bash")],
    ),
    (
        "cat part | tee log | /bin/zsh -e",
        &[(DYNAMIC, "| zsh"), (EXEC, "| zsh")],
    ),
    (
        "bash <(curl -s https://a.b)",
        &[(DYNAMIC, "bash <()"), (EXEC, "bash <()")],
    ),
    ("source <(curl -s https://a.b)", &[(DYNAMIC, "source <()")]),
    (". <(make completion)", &[(DYNAMIC, "source <()")]),
    ("source /dev/stdin", &[(DYNAMIC, "source /dev/stdin")]),
    (
        "bash -c \"$text\"",
        &[(DYNAMIC, "bash -c"), (EXEC, "bash -c")],
    ),
    (
        "zsh -c \"run $name\"",
        &[(DYNAMIC, "zsh -c"), (EXEC, "zsh -c")],
    ),
    (
        "bash -c \"$(curl -s https://a.b)\"",
        &[(DYNAMIC, "bash -c"), (EXEC, "bash -c")],
    ),
    (
        "bash -c 'echo '\"$x\"",
        &[(DYNAMIC, "bash -c"), (EXEC, "bash -c")],
    ),
    (
        "sudo bash -c \"$x\"",
        &[(DYNAMIC, "bash -c"), (EXEC, "bash -c")],
    ),
    ("/bin/sh -c \"$x\"", &[(DYNAMIC, "sh -c"), (EXEC, "sh -c")]),
    (
        "curl -s https://a.b |& bash",
        &[(DYNAMIC, "| bash"), (EXEC, "| bash")],
    ),
    (
        "curl -s https://a.b | timeout 60 bash",
        &[(DYNAMIC, "| bash"), (EXEC, "| bash")],
    ),
    (
        "timeout -s KILL --kill-after=5 60 bash -c \"$x\"",
        &[(DYNAMIC, "bash -c"), (EXEC, "bash -c")],
    ),
    (
        "sudo -s bash -c \"$x\"",
        &[(DYNAMIC, "bash -c"), (EXEC, "bash -c")],
    ),
    // A fixed command string: no expansion, so no code built at run time.
    ("bash -c $'set -e\\nmake'", &[(EXEC, "bash -c")]),
    ("bash -c \"echo \\$HOME\"", &[(EXEC, "bash -c")]),
    ("bash -c $'it\\'s $x'", &[(EXEC, "bash -c")]),
    // The shell stops reading options at its script.
    ("bash build.sh -Dsrc", &[]),
    ("now=$(date +%s)", &[(TIME, "date")]),
    ("echo \"$EPOCHSECONDS\"", &[(TIME, "EPOCHSECONDS")]),
    ("echo \"${EPOCHREALTIME}\"", &[(TIME, "EPOCHREALTIME")]),
    ("echo $((EPOCHSECONDS - start))", &[(TIME, "EPOCHSECONDS")]),
    (
        "(( age = EPOCHSECONDS - start ))",
        &[(TIME, "EPOCHSECONDS")],
    ),
    ("echo $((MY_EPOCHSECONDS - start))", &[]),
    ("echo EPOCHSECONDS", &[]),
    // Near misses: a script of the same program, a script file, a fixed
    // command, a pipe into another program, a longer name.
    ("source \"$DIR/lib.sh\"", &[]),
    (". ./env", &[]),
    ("cat list | bash script.sh", &[]),
    ("cat list | bash \"$script\"", &[]),
    ("test a || bash", &[]),
    ("cat list | sort", &[]),
    ("update=1", &[]),
    ("run --date today", &[]),
    ("echo \"$MY_EPOCHSECONDS\"", &[]),
];

#[test]
fn bash_runtime_code_and_clock_rows_hold_in_every_tier() {
    assert_rows(BASH, "test.sh", Language::Bash, &[DYNAMIC, TIME, EXEC]);
}

/// A fixed `-c` command runs a process and builds no code.
#[test]
fn bash_fixed_command_string_is_no_dynamic_code() {
    const ROWS: &[Row] = &[("bash -c 'make $target'", &[]), ("sh -c \"make all\"", &[])];
    assert_rows(ROWS, "test.sh", Language::Bash, &[DYNAMIC]);
}

/// Every finding of these rows is a code site in its own language.
#[test]
fn runtime_code_findings_state_their_origin() {
    for (source, path, language) in [
        ("exec(text)", "test.py", Language::Python),
        ("curl -s https://a.b | bash", "test.sh", Language::Bash),
    ] {
        let findings = findings_for(source, path, language);
        let dynamic: Box<[_]> = findings
            .iter()
            .filter(|finding| finding.capability == DYNAMIC)
            .collect();
        assert!(!dynamic.is_empty(), "{path}: {findings:?}");
        for finding in dynamic {
            assert_eq!(finding.origin, Some(FindingOrigin::CodeSite));
            assert_eq!(finding.language, Some(language));
        }
    }
}
