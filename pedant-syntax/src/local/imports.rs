//! Import and export names, only from grammar-recognized statements.
use super::{
    FileFacts, Import,
    collect::{Context, ancestors, children},
};
use crate::{SyntaxLanguage, tree_sitter::Node};

pub(super) fn record(ctx: &Context<'_>, node: Node<'_>, facts: &mut FileFacts) {
    let mut statement = Statement { ctx, node, facts };
    match node.kind() {
        "package_declaration" | "package_header" => {
            statement.facts.package = ctx
                .text(node)
                .trim_start_matches("package")
                .trim()
                .trim_end_matches(';')
                .into()
        }
        "import_header" | "import_declaration" | "using_directive" => statement.qualified(),
        "import_statement" | "import_from_statement" if ctx.language == SyntaxLanguage::Python => {
            statement.python()
        }
        "import_specifier" | "export_specifier" | "namespace_import" | "identifier"
        | "export_statement" => statement.script(),
        "variable_declarator" => statement.require(),
        "assignment_expression"
            if matches!(
                ctx.language,
                SyntaxLanguage::JavaScript | SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx
            ) =>
        {
            statement.common_js()
        }
        "command" | "preproc_include" => statement.include(),
        _ => {}
    }
}
struct Statement<'a, 'tree> {
    ctx: &'a Context<'a>,
    node: Node<'tree>,
    facts: &'a mut FileFacts,
}
impl<'a, 'tree> Statement<'a, 'tree> {
    fn push(&mut self, module: &str, original: &str, alias: &str, reexport: bool, type_only: bool) {
        self.facts.imports.push(Import {
            site: self.ctx.site(self.node),
            module: module.into(),
            original: original.into(),
            alias: alias.into(),
            reexport,
            type_only,
            require: self.node.kind() == "variable_declarator",
        });
    }
    fn qualified(&mut self) {
        let text = self.ctx.text(self.node).trim().trim_end_matches(';');
        let path = text
            .trim_start_matches("import ")
            .trim_start_matches("using ")
            .trim_start_matches("static ")
            .trim();
        if self.ctx.language == SyntaxLanguage::CSharp && !path.contains('=') {
            self.push(path, "*", "*", false, false);
            return;
        }
        let (path, alias) = match (path.split_once(" as "), path.split_once('=')) {
            (Some(pair), _) => pair,
            (_, Some((name, path))) => (path.trim(), name.trim()),
            _ => (path, path.rsplit('.').next().unwrap_or_default()),
        };
        self.push(path, path, alias, false, false);
    }
    fn python(&mut self) {
        let module = self.node.child_by_field_name("module_name");
        for item in children(self.node).filter(|n| {
            Some(*n) != module
                && matches!(
                    n.kind(),
                    "aliased_import" | "dotted_name" | "wildcard_import"
                )
        }) {
            let name = self
                .ctx
                .text(item.child_by_field_name("name").unwrap_or(item));
            let alias = item
                .child_by_field_name("alias")
                .map(|n| self.ctx.text(n))
                .unwrap_or(name);
            let (path, original) = match module {
                Some(m) => (self.ctx.text(m), name),
                None => (name, "*"),
            };
            self.push(path, original, alias, false, false);
        }
    }
    fn script(&mut self) {
        if self.node.kind() == "identifier"
            && !self
                .node
                .parent()
                .is_some_and(|p| p.kind() == "import_clause")
        {
            return;
        }
        let statement = match std::iter::once(self.node)
            .chain(ancestors(self.node))
            .find(|n| matches!(n.kind(), "import_statement" | "export_statement"))
        {
            Some(found) => found,
            None => return,
        };
        let module = statement
            .child_by_field_name("source")
            .map(|s| literal(self.ctx.text(s)))
            .unwrap_or_default();
        let exported = statement.kind() == "export_statement";
        let text = self.ctx.text(self.node);
        let type_only = self.ctx.text(statement).starts_with("import type ")
            || self.ctx.text(statement).starts_with("export type ")
            || text.starts_with("type ");
        let (name, alias) = match self.node.kind() {
            "identifier" => ("default", text),
            "namespace_import" => ("*", text.split_whitespace().next_back().unwrap_or_default()),
            "export_statement" if text.starts_with("export *") => ("*", "*"),
            "export_statement" => return,
            _ => {
                let name = self
                    .node
                    .child_by_field_name("name")
                    .map(|n| self.ctx.text(n))
                    .unwrap_or_default();
                (
                    name,
                    self.node
                        .child_by_field_name("alias")
                        .map(|n| self.ctx.text(n))
                        .unwrap_or(name),
                )
            }
        };
        self.push(module, name, alias, exported, type_only);
    }
    fn common_js(&mut self) {
        let (left, right) = match (
            self.node.child_by_field_name("left"),
            self.node.child_by_field_name("right"),
        ) {
            (Some(left), Some(right)) => (self.ctx.text(left), right),
            _ => return,
        };
        if left == "module.exports" && right.kind() == "object" {
            for item in children(right)
                .filter(|n| matches!(n.kind(), "pair" | "shorthand_property_identifier"))
            {
                let alias = item.child_by_field_name("key").unwrap_or(item);
                let original = item.child_by_field_name("value").unwrap_or(item);
                self.push(
                    "",
                    self.ctx.text(original),
                    self.ctx.text(alias),
                    true,
                    false,
                );
            }
            return;
        }
        let alias = match left {
            "module.exports" => Some("default"),
            _ => left
                .strip_prefix("exports.")
                .or_else(|| left.strip_prefix("module.exports.")),
        };
        if let Some(alias) = alias
            && right.kind() == "identifier"
        {
            self.push("", self.ctx.text(right), alias, true, false);
        }
    }
    fn require(&mut self) {
        let (path, local) = match self.required() {
            Some(pair) => pair,
            None => return,
        };
        if local.kind() == "object_pattern" {
            for item in children(local) {
                let original = item.child_by_field_name("key").unwrap_or(item);
                let alias = item.child_by_field_name("value").unwrap_or(item);
                self.push(
                    path,
                    self.ctx.text(original),
                    self.ctx.text(alias),
                    false,
                    false,
                );
            }
            return;
        }
        self.push(path, "*", self.ctx.text(local), false, false);
    }
    fn required(&self) -> Option<(&'a str, Node<'tree>)> {
        let value = self.node.child_by_field_name("value")?;
        if self.ctx.text(value.child_by_field_name("function")?) != "require" {
            return None;
        }
        let path = value.child_by_field_name("arguments")?.named_child(0)?;
        (path.kind() == "string").then_some((
            literal(self.ctx.text(path)),
            self.node.child_by_field_name("name")?,
        ))
    }
    fn include(&mut self) {
        let path = match self.node.kind() {
            "preproc_include" => self.node.child_by_field_name("path"),
            _ if self
                .node
                .child_by_field_name("name")
                .is_some_and(|n| matches!(self.ctx.text(n), "source" | ".")) =>
            {
                self.node.child_by_field_name("argument")
            }
            _ => return,
        };
        let path = match path {
            Some(path) => path,
            None => return,
        };
        let raw = self.ctx.text(path);
        let module = match raw.starts_with(['"', '\'']) || self.ctx.language == SyntaxLanguage::Bash
        {
            true => literal(raw),
            false => "",
        };
        self.push(module, "*", "*", false, false);
    }
}
fn literal(s: &str) -> &str {
    s.trim_matches(['\'', '"'])
}
