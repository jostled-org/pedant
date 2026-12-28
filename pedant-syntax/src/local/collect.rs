//! Collect sites from the same cursor and parser session as the outline.
use super::{Binding, Declaration, FileFacts, Site, calls, imports};
use crate::{
    StructureError, StructureInventoryLimits, StructureRecord, SyntaxLanguage,
    tree_sitter::{Node, parse_bound},
};
use pedant_types::{ResolutionGap, SourcePosition, StructureSpan};

/// Parse one local source, retaining structure ordinals and name coordinates.
pub fn facts(
    source: &str,
    language: SyntaxLanguage,
    limits: StructureInventoryLimits,
) -> Result<(Box<[StructureRecord]>, FileFacts), StructureError> {
    let parsed =
        parse_bound(source, language).ok_or(StructureError::BackendUnavailable { language })?;
    if parsed.has_errors() {
        return Err(StructureError::Recovered { language });
    }
    let mut facts = FileFacts::default();
    let limit = limits.max_structures_per_source();
    let inventory = crate::structure::ts::observed(
        parsed.root(),
        source,
        language,
        limits,
        |node, owner, named| {
            let context = Context {
                source,
                language,
                owner,
            };
            if let Some((ordinal, name)) = named {
                facts
                    .declarations
                    .push(context.definition(node, ordinal, name));
            }
            context.collect(node, &mut facts);
            let count =
                facts.calls.len() + facts.imports.len() + facts.bindings.len() + facts.macros.len();
            match count > limit as usize {
                true => Err(StructureError::StructureCapacityExceeded { limit }),
                false => Ok(()),
            }
        },
    )?;
    Ok((inventory.retained(), facts))
}

pub(super) struct Context<'a> {
    pub source: &'a str,
    pub language: SyntaxLanguage,
    pub owner: Option<u32>,
}
pub(super) fn ancestors(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.parent(), |node| node.parent())
}
pub(super) fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.child_count()).filter_map(move |i| node.named_child(i))
}
impl<'a> Context<'a> {
    pub fn text(&self, node: Node<'_>) -> &'a str {
        self.source.get(node.byte_range()).unwrap_or_default()
    }
    pub fn site(&self, node: Node<'_>) -> Site {
        let start = node.start_position();
        let end = node.end_position();
        Site {
            span: StructureSpan::new(node.byte_range(), start.row as u32 + 1, end.row as u32 + 1),
            start: SourcePosition::new(start.row as u32, start.column as u32),
            end: SourcePosition::new(end.row as u32, end.column as u32),
            owner: self.owner,
        }
    }
    fn collect(&self, node: Node<'_>, facts: &mut FileFacts) {
        if !node.is_named() {
            return;
        }
        if let Some(call) = calls::invocation(self, node) {
            facts.calls.push(call);
        }
        imports::record(self, node, facts);
        if matches!(node.kind(), "preproc_function_def" | "preproc_def")
            && let Some(name) = node.child_by_field_name("name")
        {
            facts.macros.insert(self.text(name).into());
        }
        if let Some(binding) = self.binding(node) {
            facts.bindings.push(binding);
        }
    }
    fn definition(&self, node: Node<'_>, ordinal: u32, name: Node<'_>) -> Declaration {
        let export = ancestors(node)
            .take(2)
            .find(|parent| parent.kind() == "export_statement");
        let qualifier = name
            .parent()
            .filter(|p| p.kind() == "qualified_identifier")
            .and_then(|p| p.child_by_field_name("scope"))
            .map(|scope| self.text(scope))
            .unwrap_or_default();
        let prototype = matches!(
            node.kind(),
            "declaration"
                | "field_declaration"
                | "function_signature"
                | "method_signature"
                | "abstract_method_signature"
        );
        let prefix = self
            .source
            .get(node.start_byte()..name.start_byte())
            .unwrap_or_default();
        let uncertainty = uncertainty(node, prefix, prototype);
        Declaration {
            ordinal,
            site: self.site(name),
            qualifier: qualifier.into(),
            arity: generic_arity(self.language, node),
            uncertainty,
            exported: export.is_some(),
            default_export: export.is_some_and(|e| self.text(e).starts_with("export default")),
        }
    }
    fn binding(&self, node: Node<'_>) -> Option<Binding> {
        let parent = node.parent()?;
        let (name, receiver) = match node.kind() {
            "identifier"
                if matches!(
                    parent.kind(),
                    "parameters" | "formal_parameters" | "lambda_parameters"
                ) || parent.child_by_field_name("parameter") == Some(node) =>
            {
                (node, None)
            }
            "required_parameter"
            | "optional_parameter"
            | "formal_parameter"
            | "typed_parameter"
            | "parameter"
            | "default_parameter"
            | "catch_formal_parameter" => (
                node.child_by_field_name("name")
                    .or_else(|| node.child_by_field_name("pattern"))
                    .or_else(|| node.named_child(0))?,
                node.child_by_field_name("type"),
            ),
            "variable_declarator"
            | "assignment"
            | "assignment_expression"
            | "augmented_assignment"
            | "named_expression" => self.assigned(node, parent)?,
            "init_declarator" | "parameter_declaration" => (
                node.child_by_field_name("declarator")?,
                node.child_by_field_name("type"),
            ),
            _ => return None,
        };
        let scope = ancestors(node).find(|p| {
            matches!(
                p.kind(),
                "function_definition"
                    | "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
                    | "method_declaration"
                    | "local_function_statement"
                    | "lambda"
                    | "lambda_expression"
                    | "constructor_declaration"
                    | "statement_block"
                    | "compound_statement"
                    | "program"
                    | "module"
                    | "translation_unit"
                    | "source_file"
                    | "compilation_unit"
            ) || p.kind() == "block" && self.language != SyntaxLanguage::Python
        })?;
        Some(Binding {
            name: self.text(name).into(),
            scope: scope.byte_range(),
            receiver: receiver.map(|t| self.text(t).trim_start_matches(':').trim().into()),
        })
    }
}
fn uncertainty(node: Node<'_>, prefix: &str, prototype: bool) -> Option<ResolutionGap> {
    if node.kind() == "decorated_definition"
        || node
            .prev_named_sibling()
            .is_some_and(|n| n.kind() == "decorator")
    {
        return Some(ResolutionGap::MacroExpansion);
    }
    if ancestors(node).any(|p| {
        p.kind().starts_with("preproc_if")
            || matches!(
                p.kind(),
                "if_statement" | "case_statement" | "conditional_statement"
            )
    }) {
        return Some(ResolutionGap::ConditionalCompilation);
    }
    if prototype
        || node
            .parent()
            .is_some_and(|p| p.kind() == "template_declaration")
    {
        return Some(ResolutionGap::UnsupportedSyntax);
    }
    prefix
        .split_whitespace()
        .any(|word| matches!(word, "virtual" | "override" | "abstract" | "open"))
        .then_some(ResolutionGap::DynamicDispatch)
}
impl Context<'_> {
    fn assigned<'tree>(
        &self,
        node: Node<'tree>,
        parent: Node<'tree>,
    ) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
        let value = node
            .child_by_field_name("value")
            .or_else(|| node.child_by_field_name("right"))
            .or_else(|| {
                node.named_child(1)
                    .filter(|n| n.kind() == "object_creation_expression")
            });
        if value.is_some_and(|v| {
            matches!(
                v.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            ) || self.text(v).starts_with("require(")
        }) {
            return None;
        }
        Some((
            node.child_by_field_name("name")
                .or_else(|| node.child_by_field_name("left"))?,
            value
                .and_then(|v| {
                    v.child_by_field_name("constructor")
                        .or_else(|| v.child_by_field_name("type"))
                })
                .or_else(|| parent.child_by_field_name("type")),
        ))
    }
}

fn generic_arity(language: SyntaxLanguage, node: Node<'_>) -> usize {
    if language != SyntaxLanguage::CSharp
        || !matches!(
            node.kind(),
            "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "record_declaration"
        )
    {
        return 0;
    }
    children(node)
        .find(|n| n.kind() == "type_parameter_list")
        .map_or(0, |list| list.named_child_count())
}
