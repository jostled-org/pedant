//! One source per current-Kotlin construct, and the structures each states.

use pedant_syntax::StructureKind;

use super::rows::{Expected, row};

/// One current-Kotlin construct per row, each read whole.
///
/// The grammar decides coverage: a refused tree removes the file from every
/// judgment, so each construct below is one the corpus probe found refused by
/// an older grammar.
pub(super) const CURRENT_SYNTAX: &[(&str, &str, &[Expected])] = &[
    (
        "a when guard",
        "\
fun guard(s: Any, n: Int) =
    when (s) {
        is String if n > 0 -> 1
        else -> 2
    }
",
        &[row(
            StructureKind::Function,
            Some("guard"),
            None,
            (1, 5),
            "fun guard(",
            "-> 2\n    }",
        )],
    ),
    (
        "a multi-dollar string",
        "\
val json = $$\"\"\"
    { \"a\": \"$${'$'}x\" }
    \"\"\"
",
        &[row(
            StructureKind::Variable,
            Some("json"),
            None,
            (1, 3),
            "val json = $$",
            "\"\"\"",
        )],
    ),
    (
        "context parameters",
        "\
context(log: Logger)
fun ctx(x: Int) {
    log.info(x)
}
",
        &[row(
            StructureKind::Function,
            Some("ctx"),
            None,
            (1, 4),
            "context(log: Logger)",
            "log.info(x)\n}",
        )],
    ),
    (
        "an explicit backing field",
        "\
class Box {
    val names: List<String>
        field = mutableListOf()
}
",
        &[
            row(
                StructureKind::Class,
                Some("Box"),
                None,
                (1, 4),
                "class Box {",
                "mutableListOf()\n}",
            ),
            row(
                StructureKind::Field,
                Some("names"),
                Some(0),
                (2, 3),
                "val names: List<String>",
                "field = mutableListOf()",
            ),
        ],
    ),
    (
        "a one-line class body",
        "\
sealed interface S
class Holder { data object A : S }
",
        &[
            row(
                StructureKind::Interface,
                Some("S"),
                None,
                (1, 1),
                "sealed interface S",
                "sealed interface S",
            ),
            row(
                StructureKind::Class,
                Some("Holder"),
                None,
                (2, 2),
                "class Holder {",
                ": S }",
            ),
            row(
                StructureKind::Class,
                Some("A"),
                Some(1),
                (2, 2),
                "data object A",
                ": S",
            ),
        ],
    ),
];
