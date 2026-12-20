//! The types a Kotlin source declares: their methods and forwarders, and how
//! they connect.

use crate::kotlin_facts::facts;

pub(crate) fn kotlin_types_count_their_own_non_override_methods() {
    let source = "\
class C : Base() {
    override fun a() = 1
    @Keep private override fun b() = 1
    fun c() = 1
    fun d()
    companion object { fun m() = 1 }
    class Nested { fun n() = 1 }
}
class D { companion object Z { fun m() = 1 } }
interface I { fun a(); fun b() = 1 }
enum class E { A { override fun x() {}; fun y() {} }; fun z() {} }
object O { fun a() {} }
val anonymous = object : I { fun own() {} }
";
    let found = facts(source);
    let types: Vec<_> = found
        .types
        .iter()
        .map(|kind| {
            let span = kind.span;
            (&*kind.name, span.line, span.column, kind.method_count)
        })
        .collect();
    assert_eq!(
        types,
        [
            ("C", 1, 0, 2),
            ("Companion", 6, 4, 1),
            ("Nested", 7, 4, 1),
            ("D", 9, 0, 0),
            ("Z", 9, 10, 1),
            ("I", 10, 0, 2),
            ("E", 11, 0, 1),
            ("O", 12, 0, 1),
        ]
    );
}

/// Methods that hand the whole job to a property.
const FORWARDERS: &[&str] = &[
    "fun m() = own.m()",
    "fun m() = held.m(1, x)",
    "fun m() { own.m() }",
    "fun m(): Int { return own.m() }",
    "fun m(): Int { return@m own.m() }",
    "fun m() = (own.m())",
    "fun m() = (own).m()",
    "fun m() = own?.m()",
    "fun m() = own!!.m()",
    "fun m() = this.own.m()",
    "fun m() = this@C.own.m()",
    "fun X.m() = own.m()",
    "fun X.m() = this@C.own.m()",
];

/// Methods that do more, or whose receiver is no property of the class.
const WORKERS: &[&str] = &[
    "fun m(own: D) = own.m()",
    "fun m() = own",
    "fun m() = own.inner.m()",
    "fun m() = this.own.inner.m()",
    "fun m() = plain.m()",
    "fun m() = this.plain.m()",
    "fun m() = Factory.m()",
    "fun m() { own.m(); held.m() }",
    "fun m() { throw own.m() }",
    "fun m() = own.m() + 1",
    // The receiver of an extension is what `this` names inside it.
    "fun X.m() = this.own.m()",
    "fun m() = this@Other.own.m()",
    // A function value is a body of its own.
    "fun m() = own.m { it.x() }",
    "fun m() = own.m(1) { x() }",
    "fun m() = own.m({ x() })",
    "fun m() = own.m(block = { x() })",
    "fun m() = own.m(fun() { x() })",
    "fun m() = own.m(l@ { x() })",
];

pub(crate) fn kotlin_forwarders_hand_the_whole_job_to_a_property() {
    for (methods, forwarders) in [(FORWARDERS, 1), (WORKERS, 0)] {
        for method in methods {
            let source =
                format!("class C(val own: D, plain: D) {{\nval held = D()\n{method}\n}}\n");
            let counted = &facts(&source).types[0];
            assert_eq!(
                (counted.method_count, counted.forwarder_count),
                (1, forwarders),
                "{method}"
            );
        }
    }
}

/// The pairs of top-level types `source` connects, each pair in name order.
fn connected(source: &str) -> Vec<(String, String)> {
    let found = facts(source);
    let name = |index: usize| found.type_graph.names[index].to_string();
    found
        .type_graph
        .edges
        .iter()
        .map(|&(from, to)| (name(from), name(to)))
        .collect()
}

/// Whether `A` and `B` connect in each source, and by what.
const CONNECTIONS: &[(&str, &str, bool)] = &[
    ("a supertype", "class A : B()\nopen class B", true),
    (
        "a delegated supertype",
        "class A(b: B) : B by b\ninterface B",
        true,
    ),
    ("a constructor", "class A(val b: List<B?>)\nclass B", true),
    (
        "a property type",
        "class A { lateinit var b: B }\nclass B",
        true,
    ),
    (
        "a parameter",
        "class A { fun f(b: (B) -> Unit) {} }\nclass B",
        true,
    ),
    (
        "a return type",
        "class A { fun f(): B? = null }\nclass B",
        true,
    ),
    (
        "a constructor call",
        "class A { fun f() { B() } }\nclass B",
        true,
    ),
    (
        "an object",
        "class A { fun f() = B.make() }\nobject B",
        true,
    ),
    (
        "a class literal",
        "class A { val k = B::class }\nclass B",
        true,
    ),
    ("a template", "class A { val k = \"$B\" }\nobject B", true),
    (
        "a type test",
        "class A { fun f(x: Any) = x is B }\nclass B",
        true,
    ),
    (
        "a nested class",
        "class A { class N(val b: B) }\nclass B",
        true,
    ),
    ("an alias", "typealias A = Map<Int, B>\nclass B", true),
    ("a function", "class A\nclass B\nfun f(a: A) { B() }", true),
    ("a receiver", "class A\nclass B\nfun A.f(): B = g()", true),
    ("a property", "class A\nclass B\nval p: A = make(B())", true),
    (
        "an accessor",
        "class A\nclass B\nval A.p: Int\n  get() = B()",
        true,
    ),
    (
        "a setter",
        "class A\nclass B\nvar A.p: Int\n  set(v) { B() }",
        true,
    ),
    (
        "an accessor after a comment",
        "class A\nclass B\nval A.p: Int\n  // why\n  get() = B()",
        true,
    ),
    (
        "a constructor default",
        "class A(val x: I = B)\nobject B",
        true,
    ),
    (
        "a constructor reference",
        "class A { val f = ::B }\nclass B",
        true,
    ),
    (
        "an anonymous function's receiver",
        "class A { val f = fun B.(x: Int) {} }\nclass B",
        true,
    ),
    ("an argument", "class A { val f = x.y(B) }\nobject B", true),
    (
        "a named argument's value",
        "class A { val f = x.y(a = B) }\nobject B",
        true,
    ),
    (
        "an escaped name",
        "class A { val b: `B`? = null }\nclass B",
        true,
    ),
    (
        "a declaration with an escaped name",
        "class A { val b: B? = null }\nclass `B`",
        true,
    ),
    ("nothing", "class A { fun f() = 1 }\nclass B", false),
    (
        "a member reference",
        "class A { val f = x::B }\nobject B",
        false,
    ),
    (
        "a constructor parameter's name",
        "class A(B: Int = 1)\nclass B",
        false,
    ),
    (
        "a setter parameter's name",
        "class A { var x = 1\n set(B) {} }\nclass B",
        false,
    ),
    (
        "an argument's name",
        "class A { val f = x.y(B = 1) }\nclass B",
        false,
    ),
    ("an enum entry's name", "enum class A { B }\nclass B", false),
    (
        "a caught error's name",
        "class A { fun f() { try { g() } catch (B: E) {} } }\nclass B",
        false,
    ),
    (
        "a file annotation",
        "@file:Use(A::class, B::class)\nclass A\nclass B",
        false,
    ),
    ("a package", "package A.B\nclass A\nclass B", false),
    (
        "a member of another type",
        "class A { fun f(x: Kind.B) = Kind.B }\nclass B",
        false,
    ),
    (
        "a declared name",
        "class A { val B = 1; fun B(B: Int) = { B: Int -> 1 } }\nclass B",
        false,
    ),
    (
        "an import",
        "import x.A\nimport x.B\nclass A\nclass B",
        false,
    ),
    (
        "two functions",
        "class A\nclass B\nfun f(a: A) {}\nfun g(b: B) {}",
        false,
    ),
];

pub(crate) fn kotlin_type_graph_edges_follow_the_mixed_concerns_meaning() {
    for &(what, source, joined) in CONNECTIONS {
        let expected = match joined {
            true => vec![(String::from("A"), String::from("B"))],
            false => Vec::new(),
        };
        assert_eq!(connected(source), expected, "{what}");
    }
    let named = facts("enum class D\nobject C\ninterface B\ntypealias A = Int\nfun F() {}\n");
    let names: Vec<_> = named.type_graph.names.iter().map(|name| &**name).collect();
    assert_eq!(names, ["A", "B", "C", "D"]);
}

/// A statement of a script is code that uses the script's types together.
pub(crate) fn kotlin_script_statements_connect_the_types_they_name() {
    let source = "class A\nclass B\nclass C\nrun(A(), B())\nC()\n";
    assert_eq!(connected(source), [(String::from("A"), String::from("B"))]);
}
