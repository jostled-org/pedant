//! C# name binding across partial declarations and namespaces.
use super::languages::{check, rows};
use crate::index::{fixture::Repository, harness::indexed};
use pedant_snippet::{GraphCertainty, RelationDirection};
#[test]
fn csharp_generic_and_plain_owners_are_distinct() {
    let repo = Repository::of(&[
        ("model/Lib.csproj", "<Project/>"),
        (
            "model/Generic.cs",
            "namespace Lib; partial class A<T> {public static int answer()=>1;}",
        ),
        (
            "model/Plain.cs",
            "namespace Lib; class A {public static int answer()=>2;}",
        ),
        (
            "model/Other.cs",
            "namespace Lib; partial class A<T> {public int run()=>answer();}",
        ),
        (
            "model/Use.cs",
            "using Lib; class Use { int run()=>A<int>.answer(); }",
        ),
    ]);
    let state = indexed(&repo);
    let selected = rows(
        &state,
        "model/Generic.cs",
        "answer",
        RelationDirection::Incoming,
    );
    assert_eq!(selected[0].edges().len(), 2, "{selected:?}");
    assert!(
        selected[0]
            .edges()
            .iter()
            .all(|edge| edge.certainty() == GraphCertainty::Resolved)
    );
    assert!(
        rows(
            &state,
            "model/Plain.cs",
            "answer",
            RelationDirection::Incoming
        )[0]
        .edges()
        .is_empty()
    );
}
#[test]
fn csharp_alias_static_import_and_constructed_receiver() {
    let lib = "namespace Lib; public class Tools{public static void answer(){}}";
    for (call, certainty) in [
        (
            "using T = Lib.Tools; class Use {void run(){ T.answer(); }}",
            GraphCertainty::Resolved,
        ),
        (
            "using static Lib.Tools; class Use {void run(){ answer(); }}",
            GraphCertainty::Resolved,
        ),
        (
            "using Lib; class Use {void run(){ var tools=new Tools(); tools.answer(); }}",
            GraphCertainty::Possible,
        ),
    ] {
        let body = match certainty {
            GraphCertainty::Resolved => lib,
            GraphCertainty::Possible => "namespace Lib; public class Tools{public void answer(){}}",
        };
        check(
            &[("Lib.cs", body), ("Use.cs", call)],
            "Lib.cs",
            "Use.cs",
            certainty,
        );
    }
}
