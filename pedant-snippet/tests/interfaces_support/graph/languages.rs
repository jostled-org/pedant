//! Definition and caller navigation across the local graph producers.
use super::fixture::{handle, whole_page};
use super::selection::kinds;
use crate::index::fixture::Repository;
use crate::index::harness::indexed;
use pedant_snippet::{
    CodeIntelligenceState, EdgeKind, GraphCertainty, RelationDirection, RelationNeighborhood,
    RelationQuery,
};

pub(super) fn rows(
    state: &CodeIntelligenceState,
    path: &str,
    name: &str,
    direction: RelationDirection,
) -> Box<[RelationNeighborhood]> {
    let query = RelationQuery {
        structure: handle(state, path, name),
        project: None,
        direction,
        edges: kinds(&[EdgeKind::Call]),
        max_depth: 1,
    };
    state
        .query_relations(&query, &whole_page())
        .unwrap_or_else(|e| panic!("{path} {e:?} {:?}", state.issues()))
        .into_result()
}
pub(super) fn check(files: &[(&str, &str)], target: &str, caller: &str, certainty: GraphCertainty) {
    let repo = Repository::of(files);
    let state = indexed(&repo);
    let selected = handle(&state, target, "answer");
    let read = state.read_structure(selected).unwrap().into_result();
    let position = read.structure().span().byte_range();
    let text = files.iter().find(|(path, _)| *path == target).unwrap().1;
    assert_eq!(read.text(), &text[position.clone()]);
    let found = state.outline_file(target).unwrap().into_result();
    assert!(found.structures().iter().any(|r| r.handle() == selected));
    let prefix = &text[..position.start + read.text().find("answer").unwrap()];
    let column = prefix.rsplit('\n').next().unwrap().len() as u32 + 1;
    let at = state
        .structure_at(
            target,
            prefix.matches('\n').count() as u32 + 1,
            Some(column),
        )
        .unwrap()
        .into_result();
    assert_eq!(at.structure().handle(), selected);
    let incoming = rows(&state, target, "answer", RelationDirection::Incoming);
    let outgoing = rows(&state, caller, "run", RelationDirection::Outgoing);
    assert!(
        incoming.iter().any(
            |row| row.edges().iter().any(|edge| edge.target() == row.seed()
                && edge.certainty() == certainty
                && outgoing.iter().any(|other| other.project() == row.project()
                    && other.seed() == edge.source()
                    && other.edges().contains(edge)))
        ),
        "{files:?} {incoming:?} {outgoing:?}"
    );
}
#[test]
fn local_callers() {
    for (path, source) in [
        (
            "a.ts",
            "export const answer = () => 42; function run(){ return answer(); }",
        ),
        ("a.js", "function answer(){} function run(){ answer(); }"),
        ("a.py", "def answer(): pass\ndef run(): answer()\n"),
        ("a.cpp", "void answer() {} void run() { answer(); }"),
        (
            "a.cu",
            "__global__ void answer() {} void run() { answer<<<1,1>>>(); }",
        ),
        (
            "a.hip",
            "__global__ void answer() {} void run() { answer<<<1,1>>>(); }",
        ),
        (
            "A.java",
            "class A { static void answer(){} void run(){ answer(); } }",
        ),
        ("a.kt", "fun answer() = 42\nfun run() = answer()\n"),
        (
            "A.cs",
            "class A { static void answer(){} void run(){ answer(); } }",
        ),
        ("a.sh", "answer() { :; }\nrun() { answer; }\n"),
    ] {
        check(&[(path, source)], path, path, GraphCertainty::Resolved);
    }
}
#[test]
fn imported_callers() {
    for (target, body, caller, call) in [
        (
            "lib.ts",
            "export function answer(){}",
            "run.ts",
            "import {answer as get} from './lib'; function run(){ get(); }",
        ),
        (
            "lib.js",
            "export function answer(){}",
            "run.js",
            "import * as lib from './lib.js'; function run(){ lib.answer(); }",
        ),
        (
            "pkg/lib.py",
            "def answer(): pass\n",
            "pkg/main.py",
            "from .lib import answer as get\nasync def run(): get()\n",
        ),
        (
            "a.hpp",
            "inline int answer(){return 42;}",
            "b.cpp",
            "#include \"a.hpp\"\nint run(){ return answer(); }",
        ),
        (
            "a.cuh",
            "__global__ void answer() {}",
            "b.cu",
            "#include \"a.cuh\"\nvoid run(){answer<<<1,1>>>();}",
        ),
        (
            "A.java",
            "package lib; public class A { public static void answer() {} }",
            "B.java",
            "import static lib.A.answer; class B {void run(){answer();}}",
        ),
        (
            "a.kt",
            "package lib\nfun answer() = 42\n",
            "b.kt",
            "import lib.answer as get\nfun run() = get()\n",
        ),
        (
            "a.cs",
            "namespace Lib; partial class A { static void answer(){} }",
            "b.cs",
            "namespace Lib; partial class A { void run(){answer();} }",
        ),
    ] {
        check(
            &[(target, body), (caller, call)],
            target,
            caller,
            GraphCertainty::Resolved,
        );
    }
    check(
        &[
            ("a.sh", "answer(){ :; }\n"),
            ("b.sh", "source ./a.sh\nrun(){ answer; }\n"),
        ],
        "a.sh",
        "b.sh",
        GraphCertainty::Possible,
    );
    check(
        &[(
            "a.hip",
            "__global__ void answer(){} void run(){hipLaunchKernelGGL(answer,1,1,0,0);} ",
        )],
        "a.hip",
        "a.hip",
        GraphCertainty::Possible,
    );
}
#[test]
fn unresolved_sites_keep_their_owner_and_warn_without_a_false_edge() {
    let repo = Repository::of(&[
        (
            "app.ts",
            "function answer(){} function run(answer: any){answer(); unknown();}",
        ),
        ("other.ts", "function unknown(){}"),
    ]);
    let state = indexed(&repo);
    let outgoing = rows(&state, "app.ts", "run", RelationDirection::Outgoing);
    assert!(outgoing[0].edges().is_empty());
    assert_eq!(outgoing[0].unresolved().len(), 2);
    assert_eq!(
        outgoing[0].coverage(),
        pedant_snippet::StructureCoverage::Possible
    );
    let incoming = rows(&state, "app.ts", "answer", RelationDirection::Incoming);
    assert!(incoming[0].edges().is_empty());
    let json = serde_json::to_value(&incoming[0]).unwrap();
    assert_eq!(
        json["unassigned_calls"],
        serde_json::json!({"dynamic_dispatch":1,"missing_definition":1})
    );
    assert_eq!(json["coverage"], "possible");
}
#[test]
fn native_overload_declaration_remains_a_candidate_beside_a_definition() {
    let repo = Repository::of(&[(
        "app.cpp",
        "void answer(int); void answer(double) {} void run(){answer(1);}",
    )]);
    let state = indexed(&repo);
    let results = rows(&state, "app.cpp", "run", RelationDirection::Outgoing);
    let edges = results[0].edges();
    assert_eq!(edges.len(), 2, "{results:?}");
    assert!(
        edges
            .iter()
            .all(|edge| edge.certainty() == GraphCertainty::Possible)
    );
}
#[test]
fn possible_calls_retain_the_reason_even_when_filtered() {
    let repo = Repository::of(&[(
        "app.cpp",
        "template<class T> void answer(T a) {} void run(){ answer<int>(1); }",
    )]);
    let state = indexed(&repo);
    let outgoing = rows(&state, "app.cpp", "run", RelationDirection::Outgoing);
    let json = serde_json::to_value(&outgoing[0]).unwrap();
    assert_eq!(
        json["call_gaps"][0]["gaps"],
        serde_json::json!(["unsupported_syntax"])
    );
    let query = RelationQuery {
        structure: handle(&state, "app.cpp", "answer"),
        project: None,
        direction: RelationDirection::Incoming,
        edges: super::selection::certainties(&[pedant_snippet::EdgeCertainty::Resolved]),
        max_depth: 1,
    };
    let incoming = state
        .query_relations(&query, &whole_page())
        .unwrap()
        .into_result();
    assert!(incoming[0].edges().is_empty());
    assert_eq!(
        incoming[0].coverage(),
        pedant_snippet::StructureCoverage::Possible
    );
    assert_eq!(
        incoming[0].incoming_gaps(),
        &[pedant_types::ResolutionGap::UnsupportedSyntax]
    );
}

#[test]
fn script_config_controls_a_mixed_barrel_and_revision() {
    let repo = Repository::of(&[
        (
            "web/tsconfig.json",
            r#"{// local scripts
        "compilerOptions":{"allowJs":true,},}"#,
        ),
        ("web/lib.js", "export function answer(){}"),
        ("web/barrel.ts", "export {answer as get} from './lib.js';"),
        (
            "web/main.ts",
            "import {get} from './barrel'; function run(){get();}",
        ),
    ]);
    let state = indexed(&repo);
    let incoming = rows(&state, "web/lib.js", "answer", RelationDirection::Incoming);
    assert_eq!(incoming[0].edges().len(), 1);
    repo.write(
        "web/tsconfig.json",
        r#"{"compilerOptions":{"allowJs":false}}"#,
    );
    let changed = indexed(&repo);
    assert_ne!(state.index().revision(), changed.index().revision());
    let outgoing = rows(&changed, "web/main.ts", "run", RelationDirection::Outgoing);
    assert!(outgoing[0].edges().is_empty());
    assert_eq!(outgoing[0].unresolved().len(), 1);
}
#[test]
fn project_boundaries_do_not_join_partial_types() {
    let repo = Repository::of(&[
        ("a/a.csproj", "<Project/>"),
        ("b/b.csproj", "<Project/>"),
        ("a/a.cs", "partial class X{static void answer(){}}"),
        ("b/b.cs", "partial class X{void run(){answer();}}"),
    ]);
    let state = indexed(&repo);
    let outgoing = rows(&state, "b/b.cs", "run", RelationDirection::Outgoing);
    assert!(outgoing[0].edges().is_empty());
    assert_eq!(outgoing[0].unresolved().len(), 1);
}

#[test]
fn static_import_forms() {
    for (target, body, caller, call) in [
        (
            "lib.js",
            "function answer(){} module.exports={answer};",
            "run.js",
            "const {answer:get}=require('./lib'); function run(){ get(); }",
        ),
        (
            "lib.ts",
            "export default function answer(){}",
            "run.ts",
            "import get from './lib'; function run(){get();}",
        ),
        (
            "pkg/lib.py",
            "def answer(): pass\n",
            "pkg/run.py",
            "from . import lib\ndef run(): lib.answer()\n",
        ),
        (
            "lib.h",
            "int answer(){return 42;}",
            "run.cpp",
            "#include \"lib.h\"\nvoid run(){answer();}",
        ),
        (
            "Lib.cs",
            "namespace Lib {class Tools {public static int answer(){return 42;}}}",
            "Run.cs",
            "using Lib; class Run {int run(){return Tools.answer();}}",
        ),
        (
            "Lib.java",
            "package lib; class Tools {static void answer(){}}",
            "Run.java",
            "import lib.Tools; class Run {void run(){Tools.answer();}}",
        ),
        (
            "lib.kt",
            "package lib\nobject Tools { fun answer() = 42 }",
            "run.kt",
            "import lib.Tools\nfun run()=Tools.answer()",
        ),
    ] {
        check(
            &[(target, body), (caller, call)],
            target,
            caller,
            GraphCertainty::Resolved,
        );
    }
}

#[test]
fn declarations_and_invocation_forms_limit_certainty() {
    for (path, text) in [
        (
            "a.py",
            "@decorate\ndef answer(): pass\ndef run(): answer()\n",
        ),
        ("a.ts", "class A {answer(){} run(){this.answer();}}"),
        (
            "a.cs",
            "class A {virtual void answer(){} void run(){answer();}}",
        ),
        (
            "a.java",
            "class A {void answer(){} void run(A x){ x.answer(); }}",
        ),
        (
            "a.cpp",
            "void answer(){}\n#define answer() something()\nvoid run(){answer();}",
        ),
        (
            "a.cu",
            "template<class T> __global__ void answer(T a){} void run(){answer<int><<<1,1>>>(1);}",
        ),
        (
            "a.sh",
            "if test -f flag; then answer(){ :; }; fi\nrun(){answer; }\n",
        ),
    ] {
        check(&[(path, text)], path, path, GraphCertainty::Possible);
    }
}
#[test]
fn unknown_targets_do_not_create_arbitrary_edges() {
    for (path, text) in [
        (
            "a.cpp",
            "struct A { void answer(){} }; void run(){unknown.answer();}",
        ),
        (
            "a.ts",
            "function answer(){} function run(s:any){s['answer']();}",
        ),
        ("a.py", "def answer(): pass\ndef run(answer): answer()\n"),
        ("a.sh", "answer(){ :; }\nrun(){ \"$cmd\"; }"),
        ("a.kt", "fun answer() = 42\nfun run(x: Any) = x.answer()"),
        (
            "A.java",
            "class A{void answer(){} void run(X obj){obj.answer();}}",
        ),
        (
            "A.cs",
            "class A{void answer(){} void run(dynamic obj){obj.answer();}}",
        ),
        ("a.cu", "__global__ void answer(){} void run(){x.answer();}"),
        (
            "a.hip",
            "__global__ void answer(){} void run(){hipLaunchKernelGGL(get(),1,1,0,0);}",
        ),
        ("a.js", "function answer(){} function run(x){x.answer();}"),
    ] {
        let state = indexed(&Repository::of(&[(path, text)]));
        let outgoing = rows(&state, path, "run", RelationDirection::Outgoing);
        assert!(outgoing[0].edges().is_empty(), "{text}");
        assert!(!outgoing[0].unresolved().is_empty(), "{text}");
        assert_eq!(
            outgoing[0].coverage(),
            pedant_snippet::StructureCoverage::Possible,
            "{text}"
        );
    }
}

#[test]
fn shadowed_require_and_type_imports_cannot_supply_a_value() {
    for call in [
        "function run(require){const lib=require('./lib');lib.answer();}",
        "import type {answer} from './lib'; function run(){answer();}",
        "import {answer} from './lib'; function run(answer: Function){answer();}",
    ] {
        let state = indexed(&Repository::of(&[
            ("lib.ts", "export function answer(){}"),
            ("use.ts", call),
        ]));
        assert!(
            rows(&state, "lib.ts", "answer", RelationDirection::Incoming)[0]
                .edges()
                .is_empty(),
            "{call}"
        );
        assert!(
            !rows(&state, "use.ts", "run", RelationDirection::Outgoing)[0]
                .unresolved()
                .is_empty(),
            "{call}"
        );
    }
}

#[test]
fn includes_are_transitive_confined_and_cycle_safe() {
    check(
        &[
            ("lib.hpp", "#include \"top.hpp\"\nvoid answer(){}"),
            ("top.hpp", "#include \"lib.hpp\"\n"),
            (
                "main.cpp",
                "#include \"top.hpp\"\n#include \"top.hpp\"\nvoid run(){answer();}",
            ),
        ],
        "lib.hpp",
        "main.cpp",
        GraphCertainty::Resolved,
    );
    let state = indexed(&Repository::of(&[
        ("a.sh", "answer(){ :; }\n"),
        ("b.sh", "run(){ answer; }\n"),
    ]));
    let incoming = rows(&state, "a.sh", "answer", RelationDirection::Incoming);
    assert!(incoming[0].edges().is_empty());
    assert!(incoming[0].unassigned_calls().is_empty());
}

#[test]
fn unlinked_cross_language_and_failed_configs_never_claim_a_caller() {
    let state = indexed(&Repository::of(&[
        ("a.cpp", "void answer(){}"),
        ("use.py", "def run(): answer()\n"),
        ("orphan.h", "void answer();"),
    ]));
    assert!(
        rows(&state, "a.cpp", "answer", RelationDirection::Incoming)[0]
            .edges()
            .is_empty()
    );
    assert!(
        rows(&state, "use.py", "run", RelationDirection::Outgoing)[0]
            .edges()
            .is_empty()
    );
    assert!(state.outline_file("orphan.h").is_err());
    let state = indexed(&Repository::of(&[
        ("tsconfig.json", "{"),
        ("app.ts", "function answer(){}"),
    ]));
    assert!(!state.issues().is_empty());
    assert_eq!(
        super::fixture::declaration(&state, "app.ts", "answer").coverage(),
        pedant_snippet::StructureCoverage::SyntaxOnly
    );
}
