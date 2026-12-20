//! The written-down Kotlin structure table: every row of the spec's table, at
//! the top level and in a body, and the constructs it excludes.
//!
//! Kept apart from the cases that read them, which state what asserting a row
//! means.

use pedant_syntax::StructureKind;

/// One expected structure, written down in full.
///
/// The byte extent is pinned at both ends without restating whole class
/// bodies: the lines name where the text sits, and `opens` and `closes` name
/// the exact bytes it starts and ends with. A recognizer that widened a
/// declaration to a comment, or cut it short of its closing brace, fails one
/// of the three.
pub(super) struct Expected {
    pub(super) kind: StructureKind,
    pub(super) name: Option<&'static str>,
    pub(super) owner: Option<u32>,
    pub(super) lines: (u32, u32),
    pub(super) opens: &'static str,
    pub(super) closes: &'static str,
}

pub(super) const fn row(
    kind: StructureKind,
    name: Option<&'static str>,
    owner: Option<u32>,
    lines: (u32, u32),
    opens: &'static str,
    closes: &'static str,
) -> Expected {
    Expected {
        kind,
        name,
        owner,
        lines,
        opens,
        closes,
    }
}

/// Every row of the spec's structure table, at the top level and in a body.
///
/// The local `fun` and `class` inside `method`, the `fun` inside `init`, and the
/// member of the object literal are not structures. A secondary constructor, an
/// initializer block, and a primary-constructor property are not rows of the
/// table either.
pub(super) const TABLE_SOURCE: &str = "\
package a.b

typealias Name = String

const val LIMIT = 3

val top = 1

var count = 2

val handler = object : Runnable { override fun run() {} }

class Outer(val x: Int) {
    val field = 1

    constructor() : this(0)

    init {
        fun inInit() = 1
    }

    fun method(a: Int): Int {
        fun local() = 1
        class Local
        return a
    }

    companion object Factory {
        const val NESTED = 2
        fun make() = Outer(1)
    }

    object Inner

    interface Nested {
        fun ping()
    }
}

data class Data(val a: Int)

annotation class Ann

object Registry

interface Shape {
    fun area(): Int
}

fun interface Callback {
    fun call()
}

enum class Mode {
    A, B;

    fun h() = 1
}

fun String.ext() = length

fun main() {}

@Deprecated(\"old\")
fun legacy() {}

enum class Bare

val isEmpty: Boolean
    get() = true

class Accessors {
    var name: String = \"\"
        // only this file may write it
        private set

    companion object {
        typealias Id = Int
    }
}

object Store {
    fun get() = 1
}

fun outerFn() {
    class LocalWithBody {
        fun hidden() = 1
    }
}

val anonymous = object {
    class InsideLiteral {
        fun alsoHidden() = 1
    }
}
";

pub(super) const TABLE: &[Expected] = &[
    row(
        StructureKind::Package,
        Some("a.b"),
        None,
        (1, 1),
        "a.b",
        "a.b",
    ),
    row(
        StructureKind::TypeAlias,
        Some("Name"),
        None,
        (3, 3),
        "typealias Name",
        "= String",
    ),
    row(
        StructureKind::Constant,
        Some("LIMIT"),
        None,
        (5, 5),
        "const val LIMIT",
        "= 3",
    ),
    row(
        StructureKind::Variable,
        Some("top"),
        None,
        (7, 7),
        "val top",
        "= 1",
    ),
    row(
        StructureKind::Variable,
        Some("count"),
        None,
        (9, 9),
        "var count",
        "= 2",
    ),
    row(
        StructureKind::Variable,
        Some("handler"),
        None,
        (11, 11),
        "val handler",
        "fun run() {} }",
    ),
    row(
        StructureKind::Class,
        Some("Outer"),
        None,
        (13, 38),
        "class Outer(val x: Int) {",
        "    }\n}",
    ),
    row(
        StructureKind::Field,
        Some("field"),
        Some(6),
        (14, 14),
        "val field",
        "= 1",
    ),
    row(
        StructureKind::Method,
        Some("method"),
        Some(6),
        (22, 26),
        "fun method(a: Int): Int {",
        "return a\n    }",
    ),
    row(
        StructureKind::Class,
        Some("Factory"),
        Some(6),
        (28, 31),
        "companion object Factory {",
        "Outer(1)\n    }",
    ),
    row(
        StructureKind::Field,
        Some("NESTED"),
        Some(9),
        (29, 29),
        "const val NESTED",
        "= 2",
    ),
    row(
        StructureKind::Method,
        Some("make"),
        Some(9),
        (30, 30),
        "fun make()",
        "Outer(1)",
    ),
    row(
        StructureKind::Class,
        Some("Inner"),
        Some(6),
        (33, 33),
        "object Inner",
        "object Inner",
    ),
    row(
        StructureKind::Interface,
        Some("Nested"),
        Some(6),
        (35, 37),
        "interface Nested {",
        "fun ping()\n    }",
    ),
    row(
        StructureKind::Method,
        Some("ping"),
        Some(13),
        (36, 36),
        "fun ping()",
        "fun ping()",
    ),
    row(
        StructureKind::Class,
        Some("Data"),
        None,
        (40, 40),
        "data class Data",
        "(val a: Int)",
    ),
    row(
        StructureKind::Class,
        Some("Ann"),
        None,
        (42, 42),
        "annotation class Ann",
        "annotation class Ann",
    ),
    row(
        StructureKind::Class,
        Some("Registry"),
        None,
        (44, 44),
        "object Registry",
        "object Registry",
    ),
    row(
        StructureKind::Interface,
        Some("Shape"),
        None,
        (46, 48),
        "interface Shape {",
        "Int\n}",
    ),
    row(
        StructureKind::Method,
        Some("area"),
        Some(18),
        (47, 47),
        "fun area(): Int",
        "fun area(): Int",
    ),
    row(
        StructureKind::Interface,
        Some("Callback"),
        None,
        (50, 52),
        "fun interface Callback {",
        "fun call()\n}",
    ),
    row(
        StructureKind::Method,
        Some("call"),
        Some(20),
        (51, 51),
        "fun call()",
        "fun call()",
    ),
    row(
        StructureKind::Enum,
        Some("Mode"),
        None,
        (54, 58),
        "enum class Mode {",
        "= 1\n}",
    ),
    row(
        StructureKind::Method,
        Some("h"),
        Some(22),
        (57, 57),
        "fun h()",
        "= 1",
    ),
    row(
        StructureKind::Function,
        Some("ext"),
        None,
        (60, 60),
        "fun String.ext()",
        "= length",
    ),
    row(
        StructureKind::Function,
        Some("main"),
        None,
        (62, 62),
        "fun main() {}",
        "fun main() {}",
    ),
    // An annotation on its own line opens the declaration's text.
    row(
        StructureKind::Function,
        Some("legacy"),
        None,
        (64, 65),
        "@Deprecated(\"old\")\nfun legacy()",
        "{}",
    ),
    // An enum with no body is still an enum.
    row(
        StructureKind::Enum,
        Some("Bare"),
        None,
        (67, 67),
        "enum class Bare",
        "enum class Bare",
    ),
    // An accessor on the next line is part of the property's text.
    row(
        StructureKind::Variable,
        Some("isEmpty"),
        None,
        (69, 70),
        "val isEmpty: Boolean",
        "get() = true",
    ),
    row(
        StructureKind::Class,
        Some("Accessors"),
        None,
        (72, 80),
        "class Accessors {",
        "    }\n}",
    ),
    // A comment between a property and its accessor does not end the run.
    row(
        StructureKind::Field,
        Some("name"),
        Some(29),
        (73, 75),
        "var name: String",
        "private set",
    ),
    // A companion with no name states no name.
    row(
        StructureKind::Class,
        None,
        Some(29),
        (77, 79),
        "companion object {",
        "Int\n    }",
    ),
    // A type alias nested in a class body is owned by that class.
    row(
        StructureKind::TypeAlias,
        Some("Id"),
        Some(31),
        (78, 78),
        "typealias Id",
        "= Int",
    ),
    row(
        StructureKind::Class,
        Some("Store"),
        None,
        (82, 84),
        "object Store {",
        "= 1\n}",
    ),
    // A member of a named object is a method of it.
    row(
        StructureKind::Method,
        Some("get"),
        Some(33),
        (83, 83),
        "fun get()",
        "= 1",
    ),
    row(
        StructureKind::Function,
        Some("outerFn"),
        None,
        (86, 90),
        "fun outerFn() {",
        "    }\n}",
    ),
    row(
        StructureKind::Variable,
        Some("anonymous"),
        None,
        (92, 96),
        "val anonymous = object {",
        "    }\n}",
    ),
];
