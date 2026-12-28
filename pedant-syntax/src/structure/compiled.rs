//! Declaration nodes in C++, GPU dialects, Java and C#.
use super::recognize::{Recognized, extent};
use crate::{StructureKind, SyntaxLanguage, tree_sitter::Node};

pub(super) fn declaration(node: Node<'_>, language: SyntaxLanguage) -> Option<Recognized<'_>> {
    let kind = match node.kind() {
        "namespace_definition" | "namespace_declaration" | "file_scoped_namespace_declaration" => {
            StructureKind::Module
        }
        "class_specifier" | "class_declaration" | "record_declaration" => StructureKind::Class,
        "struct_specifier" | "struct_declaration" => StructureKind::Struct,
        "interface_declaration" => StructureKind::Interface,
        "enum_specifier" | "enum_declaration" => StructureKind::Enum,
        "union_specifier" => StructureKind::Union,
        "type_definition" | "alias_declaration" => StructureKind::TypeAlias,
        "local_function_statement" => StructureKind::Function,
        "method_declaration"
        | "constructor_declaration"
        | "destructor_declaration"
        | "compact_constructor_declaration" => StructureKind::Method,
        "property_declaration" => StructureKind::Field,
        "function_definition" | "declaration" | "field_declaration"
            if matches!(
                language,
                SyntaxLanguage::Cpp | SyntaxLanguage::Hip | SyntaxLanguage::Cuda
            ) =>
        {
            return cpp_function(node);
        }
        _ => return None,
    };
    let name = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("declarator"))?;
    Some(recognized(node, kind, name))
}

fn cpp_function(node: Node<'_>) -> Option<Recognized<'_>> {
    let mut declarator = node.child_by_field_name("declarator")?;
    while declarator.kind() != "function_declarator" {
        declarator = declarator.child_by_field_name("declarator")?;
    }
    let direct = declarator.child_by_field_name("declarator")?;
    let name = direct.child_by_field_name("name").unwrap_or(direct);
    let method = direct.kind() == "qualified_identifier"
        || node
            .parent()
            .is_some_and(|p| p.kind() == "field_declaration_list");
    let kind = match method {
        true => StructureKind::Method,
        false => StructureKind::Function,
    };
    let mut item = recognized(node, kind, name);
    item.body = node.kind() == "function_definition";
    Some(item)
}

fn recognized<'a>(node: Node<'a>, kind: StructureKind, name: Node<'a>) -> Recognized<'a> {
    let outer = node
        .parent()
        .filter(|p| p.kind() == "template_declaration")
        .unwrap_or(node);
    let (bytes, lines) = extent(outer, outer);
    Recognized {
        kind,
        bytes,
        lines,
        name: Some(name),
        body: true,
    }
}
