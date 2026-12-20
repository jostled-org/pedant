//! The one walk over a component's Svelte tree.

use std::ops::Range;
use std::sync::Arc;

use pedant_types::Language;

use super::depth::too_deep;
use super::error::ComponentError;
use super::model::{
    Component, ComponentPosition, ExpressionSite, Region, RegionRole, TemplateText,
};
use super::position::LineStarts;
use super::split::{await_parts, each_parts, trimmed};
use super::view::GrammarView;
use crate::tree_sitter::{ComponentRefusal, Node, first_error, parse_component, walk_levels};

/// Parse `source` as a Svelte component and state its regions, directives,
/// and elements.
///
/// The grammar reads the component's grammar view, which hides
/// what its own scan misreads and restates the Svelte 5 forms it has no rule
/// for; every region's text comes from `source` itself. A tree the grammar had
/// to recover is refused with the position of its first error, so no region
/// holds code the parser guessed at. One that makes the grammar read it over
/// and over is refused the same way, near the place that began it.
pub fn component(source: &str) -> Result<Component, ComponentError> {
    let text = Text::new(source);
    if let Some(at) = too_deep(text.view.text()) {
        return Err(text.refused_at(at));
    }
    let tree = match parse_component(text.view.text()) {
        Ok(tree) => tree,
        Err(ComponentRefusal::NoTree) => return Err(ComponentError::NoTree),
        Err(ComponentRefusal::Reread(at)) => return Err(text.refused_at(at)),
    };
    let root = tree.root_node();
    if let Some(error) = first_error(root) {
        return Err(text.refused_at(error.start_byte()));
    }
    let mut walk = Walk::new(text, root);
    walk_levels(root, |node, depth| walk.visit(node, depth));
    Ok(walk.finish())
}

/// A region found before the markup's language is known.
struct Pending {
    role: RegionRole,
    span: Range<usize>,
    /// A script's own language; `None` for markup, which follows the
    /// instance script.
    language: Option<Language>,
}

/// The component's text, read by node of the tree its view parses to.
struct Text<'source> {
    source: &'source str,
    view: GrammarView,
    lines: LineStarts,
}

impl<'source> Text<'source> {
    fn new(source: &'source str) -> Self {
        Self {
            source,
            view: GrammarView::new(source),
            lines: LineStarts::new(source),
        }
    }

    /// The component bytes `node` names.
    fn range(&self, node: Node<'_>) -> Range<usize> {
        self.view.source_range(&node.byte_range())
    }

    /// Where in the component `node` starts.
    fn start(&self, node: Node<'_>) -> ComponentPosition {
        self.position(node.start_byte())
    }

    /// Where in the component the view's byte `offset` is.
    fn position(&self, offset: usize) -> ComponentPosition {
        self.lines.position(self.view.source_offset(offset))
    }

    /// The refusal of a component the grammar could not read at `offset`.
    fn refused_at(&self, offset: usize) -> ComponentError {
        let start = self.position(offset);
        ComponentError::Syntax {
            line: start.line,
            column: start.column,
        }
    }

    fn of(&self, node: Node<'_>) -> &'source str {
        self.source.get(self.range(node)).unwrap_or("")
    }

    /// `node`'s text, where it starts.
    fn at(&self, node: Node<'_>) -> TemplateText {
        TemplateText {
            text: self.of(node).into(),
            position: self.start(node),
        }
    }

    fn attribute_name(&self, attribute: Node<'_>) -> &'source str {
        named_children(attribute, "attribute_name")
            .into_iter()
            .next()
            .map_or("", |name| self.of(name))
    }

    /// An attribute's literal value, quoted or not; empty when it has none.
    fn attribute_value(&self, attribute: Node<'_>) -> &'source str {
        let quoted = named_children(attribute, "quoted_attribute_value")
            .into_iter()
            .flat_map(|quoted| named_children(quoted, "attribute_value"));
        named_children(attribute, "attribute_value")
            .into_iter()
            .chain(quoted)
            .next()
            .map_or("", |value| self.of(value))
    }
}

/// One node the walk is inside, and the attribute it sits in, if any.
///
/// Carried down the walk, because a parent lookup walks down from the root and
/// a component may nest as deep as it is long.
#[derive(Clone)]
struct Open<'tree> {
    node: Node<'tree>,
    /// The attribute's name, shared by every expression in its value.
    attribute: Option<Arc<str>>,
}

struct Walk<'source, 'tree> {
    text: Text<'source>,
    /// The node under visit, last, and every node that holds it.
    open: Vec<Open<'tree>>,
    pending: Vec<Pending>,
    directives: Vec<TemplateText>,
    elements: Vec<TemplateText>,
    values: Vec<TemplateText>,
    instance: Option<Language>,
    module: Option<Language>,
}

impl<'source, 'tree> Walk<'source, 'tree> {
    fn new(text: Text<'source>, root: Node<'tree>) -> Self {
        Self {
            text,
            open: vec![Open {
                node: root,
                attribute: None,
            }],
            pending: Vec::new(),
            directives: Vec::new(),
            elements: Vec::new(),
            values: Vec::new(),
            instance: None,
            module: None,
        }
    }

    fn visit(&mut self, node: Node<'tree>, depth: usize) {
        self.open.truncate(depth);
        let holder = self.open.last().cloned();
        let attribute = match node.kind() {
            "attribute" => Some(self.text.attribute_name(node).into()),
            _ => holder.as_ref().and_then(|holder| holder.attribute.clone()),
        };
        self.open.push(Open { node, attribute });
        match node.kind() {
            "script_element" => self.script(node),
            "svelte_raw_text" => self.raw_text(node, holder),
            "attribute" => self.directive(node),
            "element" => self.element(node),
            "attribute_value" => self.values.push(self.text.at(node)),
            _ => {}
        }
    }

    fn push(&mut self, role: RegionRole, span: Range<usize>) {
        self.pending.push(Pending {
            role,
            span,
            language: None,
        });
    }

    /// A `<script>`: its language and context from its attributes, and its
    /// body as a region when it has one.
    fn script(&mut self, element: Node<'_>) {
        let attributes = named_children(element, "start_tag")
            .into_iter()
            .flat_map(|tag| named_children(tag, "attribute"))
            .map(|attribute| {
                (
                    self.text.attribute_name(attribute),
                    self.text.attribute_value(attribute),
                )
            })
            .collect::<Vec<_>>();
        let module = attributes
            .iter()
            .any(|(name, value)| *name == "module" || (*name == "context" && *value == "module"));
        let typed = attributes
            .iter()
            .any(|(name, value)| *name == "lang" && matches!(*value, "ts" | "typescript"));
        let language = match typed {
            true => Language::TypeScript,
            false => Language::JavaScript,
        };
        let (role, slot) = match module {
            true => (RegionRole::ModuleScript, &mut self.module),
            false => (RegionRole::InstanceScript, &mut self.instance),
        };
        *slot = Some(language);
        let body = named_children(element, "raw_text").into_iter().next();
        self.pending.extend(body.map(|body| Pending {
            role,
            span: self.text.range(body),
            language: Some(language),
        }));
    }

    /// One piece of markup raw text, as the region or regions its parent
    /// makes it.
    fn raw_text(&mut self, node: Node<'_>, holder: Option<Open<'_>>) {
        let Some(holder) = holder else {
            return;
        };
        let parent = holder.node;
        let span = trimmed(self.text.source, self.text.range(node));
        let role = match parent.kind() {
            "await_start" => return self.await_regions(span),
            "each_start" => return self.each_regions(parent, node, span),
            "attribute_name" => return self.spread_attach_or_shorthand(span),
            _ => Self::single_role(holder),
        };
        let declares = self
            .text
            .source
            .get(span.clone())
            .is_some_and(is_declaration_tag);
        let role = match (role, declares) {
            (Some(RegionRole::Expression(ExpressionSite::Text)), true) => {
                Some(RegionRole::DeclarationTag)
            }
            (role, _) => role,
        };
        if let Some(role) = role {
            self.push(role, span);
        }
    }

    fn single_role(holder: Open<'_>) -> Option<RegionRole> {
        let site = match holder.node.kind() {
            "expression" => Self::expression_site(holder),
            "if_start" | "else_if_start" => ExpressionSite::Condition,
            "key_start" => ExpressionSite::Key,
            "html_tag" => ExpressionSite::Html,
            "render_tag" => ExpressionSite::Render,
            "debug_tag" => ExpressionSite::Debug,
            "then_start" | "catch_start" => return Some(RegionRole::Binding),
            "snippet_start" => return Some(RegionRole::Parameters),
            "const_tag" => return Some(RegionRole::Declaration),
            _ => return None,
        };
        Some(RegionRole::Expression(site))
    }

    /// Text, or the value of the attribute the expression sits in.
    fn expression_site(expression: Open<'_>) -> ExpressionSite {
        expression
            .attribute
            .map_or(ExpressionSite::Text, ExpressionSite::Attribute)
    }

    fn await_regions(&mut self, span: Range<usize>) {
        let (promise, binding) = await_parts(self.text.source, span);
        self.push(RegionRole::Expression(ExpressionSite::Await), promise);
        if let Some(binding) = binding {
            self.push(RegionRole::Binding, binding);
        }
    }

    fn each_regions(&mut self, each: Node<'_>, node: Node<'_>, span: Range<usize>) {
        if each.child_by_field_name("parameter") != Some(node) {
            self.push(RegionRole::Expression(ExpressionSite::EachSource), span);
            return;
        }
        // An `{#each}` without an item binds only the `_` the view inserted,
        // which names no byte of the component.
        if span.is_empty() {
            return;
        }
        let (binding, key) = each_parts(self.text.source, span);
        self.push(RegionRole::Binding, binding);
        if let Some(key) = key {
            self.push(RegionRole::Expression(ExpressionSite::EachKey), key);
        }
    }

    /// `{...props}` holds the spread operand, and `{@attach f}`, which the
    /// view wrote as a spread, the attachment; `{name}` names an attribute by
    /// its value.
    fn spread_attach_or_shorthand(&mut self, span: Range<usize>) {
        let text = self.text.source.get(span.clone()).unwrap_or("");
        let (site, prefix) = [
            ("...", ExpressionSite::Spread),
            ("@attach", ExpressionSite::Attach),
        ]
        .into_iter()
        .find(|(prefix, _)| text.starts_with(prefix))
        .map_or((ExpressionSite::Shorthand, 0), |(prefix, site)| {
            (site, prefix.len())
        });
        let operand = trimmed(self.text.source, span.start + prefix..span.end);
        self.push(RegionRole::Expression(site), operand);
    }

    /// An attribute named with a `:`, such as `on:click` or `bind:value`.
    fn directive(&mut self, attribute: Node<'_>) {
        let name = named_children(attribute, "attribute_name")
            .into_iter()
            .next();
        let directive = name.filter(|name| {
            let text = self.text.of(*name);
            text.contains(':') && !text.starts_with('{')
        });
        let named = directive.map(|name| self.text.at(name));
        self.directives.extend(named);
    }

    fn element(&mut self, element: Node<'_>) {
        let tag = named_children(element, "start_tag")
            .into_iter()
            .chain(named_children(element, "self_closing_tag"))
            .flat_map(|tag| named_children(tag, "tag_name"))
            .next();
        let named = tag.map(|tag| TemplateText {
            text: self.text.of(tag).into(),
            position: self.text.start(element),
        });
        self.elements.extend(named);
    }

    fn finish(self) -> Component {
        let markup = self
            .instance
            .or(self.module)
            .unwrap_or(Language::JavaScript);
        let regions = self
            .pending
            .into_iter()
            .map(|pending| {
                let text = self.text.source.get(pending.span.clone()).unwrap_or("");
                let start = self.text.lines.position(pending.span.start);
                let language = pending.language.unwrap_or(markup);
                Region::new(pending.role, language, pending.span, start, text)
            })
            .collect();
        Component {
            markup,
            regions,
            directives: self.directives.into_boxed_slice(),
            elements: self.elements.into_boxed_slice(),
            values: self.values.into_boxed_slice(),
        }
    }
}

/// The named children of `node` of one kind.
fn named_children<'tree>(node: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() == kind)
        .collect()
}

/// Whether markup text `code` is a declaration tag, `{const …}` or
/// `{let …}`, rather than an expression.
fn is_declaration_tag(code: &str) -> bool {
    ["const", "let"].into_iter().any(|keyword| {
        code.strip_prefix(keyword)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
    })
}
