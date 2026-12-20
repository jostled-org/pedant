//! Whether a file only holds extensions of one type.

use pedant_syntax::tree_sitter::Node;

use crate::ir::tree::code_children;

use crate::ir::IrSpan;

use super::declarations::segments;
use super::facts::{KotlinSite, KotlinSiteKind};
use super::syntax::child_of_kind;

/// What the top-level declarations seen so far are.
#[derive(Debug)]
pub(super) enum TopLevel {
    /// There are none yet.
    Empty,
    /// They extend one type, named without its arguments and nullability.
    Extensions { receiver: Box<str>, count: usize },
    /// One is something else, or extends another type.
    Mixed,
}

impl TopLevel {
    /// Read one child of the file.
    pub(super) fn visit(&mut self, node: Node<'_>, source: &[u8]) {
        if is_no_declaration(node) {
            return;
        }
        let receiver = receiver_of(node, source);
        *self = match (std::mem::replace(self, Self::Mixed), receiver) {
            (Self::Empty, Some(receiver)) => Self::Extensions { receiver, count: 1 },
            (Self::Extensions { receiver, count }, Some(other)) if receiver == other => {
                Self::Extensions {
                    receiver,
                    count: count + 1,
                }
            }
            _ => Self::Mixed,
        };
    }

    /// The site the whole file is, at its first line.
    pub(super) fn into_site(self) -> Option<KotlinSite> {
        match self {
            Self::Extensions { receiver, count } if count > 1 => Some(KotlinSite {
                kind: KotlinSiteKind::OnlyExtensions,
                span: IrSpan { line: 1, column: 0 },
                detail: receiver,
            }),
            _ => None,
        }
    }
}

/// Whether a child of the file declares nothing. The grammar states an
/// accessor beside the property it belongs to.
fn is_no_declaration(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "shebang_line"
            | "file_annotation"
            | "package_header"
            | "import_list"
            | "import_header"
            | "getter"
            | "setter"
            | "line_comment"
            | "multiline_comment"
    ) || !node.is_named()
}

/// The type a function or property extends. An extension of its own type
/// parameter extends no one type, and neither does one of a function type.
fn receiver_of(declaration: Node<'_>, source: &[u8]) -> Option<Box<str>> {
    let mut extended = child_of_kind(declaration, "receiver_type")?;
    while extended.kind() != "user_type" {
        extended = code_children(extended).find(|child| {
            matches!(
                child.kind(),
                "user_type" | "nullable_type" | "parenthesized_type"
            )
        })?;
    }
    let name = segments(extended, source).collect::<Vec<_>>().join(".");
    let is_parameter = child_of_kind(declaration, "type_parameters")
        .into_iter()
        .flat_map(code_children)
        .any(|parameter| segments(parameter, source).any(|own| own == name));
    (!is_parameter).then(|| name.into_boxed_str())
}
