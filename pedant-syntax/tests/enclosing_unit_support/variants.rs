//! The closed vocabularies this root asserts over, each generated from one
//! list.
//!
//! Every variant array here is the set a guard compares a case table against,
//! so a variant the model gains is forced into each table that iterates it.
//! Kept apart from the per-language fixtures, which state sources rather than
//! vocabularies.

use pedant_syntax::{SourceUnitKind, SyntaxLanguage};

/// Declare one enum's variant array and its exhaustive spelling table from a
/// single list.
///
/// A hand-written fixed-size array of listed variants keeps compiling when the
/// model gains a variant: only an exhaustive match breaks, and the array
/// silently stays one short. Generating both from one list closes that. The
/// match fails to compile until the new variant is listed, listing it grows the
/// array, and a duplicated or transposed entry fails as an unreachable arm.
///
/// Re-exported below, because the failure it closes is not this module's alone:
/// every closed vocabulary this root asserts over needs it, and a second copy
/// of the macro would be a second thing to keep in step.
macro_rules! declare_variants {
    ($enum:ident, $array:ident, $spelling:ident, $($variant:ident => $name:literal),+ $(,)?) => {
        /// Every variant this list names, in declaration order.
        ///
        /// Generated beside the spelling table below, so the two cannot
        /// disagree about which variants the model declares.
        pub const $array: [$enum; [$(stringify!($variant)),+].len()] = [$($enum::$variant),+];

        /// The snake_case serialized spelling of one variant.
        ///
        /// An exhaustive match, so a new variant fails to compile until its
        /// spelling is stated in the list above.
        pub fn $spelling(value: $enum) -> &'static str {
            match value {
                $($enum::$variant => $name),+
            }
        }
    };
}

// Gated with the one root that reads it. The structure-inventory model is the
// only other closed vocabulary in this root, and it compiles only where every
// grammar is linked; an ungated re-export would be an unused import in every
// narrower profile.
#[cfg(all(
    feature = "rust",
    feature = "ts-python",
    feature = "ts-javascript",
    feature = "ts-typescript",
    feature = "ts-go",
    feature = "ts-bash",
    feature = "ts-kotlin"
))]
pub(crate) use declare_variants;

declare_variants!(
    SyntaxLanguage,
    ALL_LANGUAGES,
    language_name,
    Rust => "rust",
    Python => "python",
    JavaScript => "java_script",
    TypeScript => "type_script",
    Tsx => "tsx",
    Go => "go",
    Bash => "bash",
    Kotlin => "kotlin",
    Cpp => "cpp", Cuda=>"cuda", Hip=>"hip", Java=>"java", CSharp=>"c_sharp",
);

declare_variants!(
    SourceUnitKind,
    ALL_KINDS,
    kind_name,
    Function => "function",
    Method => "method",
    Struct => "struct",
    Enum => "enum",
    Union => "union",
    Trait => "trait",
    TypeAlias => "type_alias",
    Impl => "impl",
    Class => "class",
);
