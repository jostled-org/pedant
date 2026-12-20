//! What a component is made of, as [`super::component`] states it.

use std::ops::Range;
use std::sync::Arc;

use pedant_types::Language;

/// A parsed component: its code regions, and the markup facts no region
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// The language of the markup's expressions: the instance script's, else
    /// the module script's, else JavaScript.
    pub markup: Language,
    /// Every region, in source order.
    pub regions: Box<[Region]>,
    /// Every attribute whose name holds a `:`, such as `on:click` or
    /// `bind:value`, with or without a value.
    pub directives: Box<[TemplateText]>,
    /// The tag name of every markup element, in source order.
    pub elements: Box<[TemplateText]>,
    /// Every literal attribute value, quoted or not, in source order. The
    /// text is the value as written, `{…}` included.
    pub values: Box<[TemplateText]>,
}

/// A one-based line, and a one-based UTF-8 byte column within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ComponentPosition {
    /// One-based line.
    pub line: usize,
    /// One-based UTF-8 byte column.
    pub column: usize,
}

/// Text the markup states, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateText {
    /// The text as written.
    pub text: Box<str>,
    /// Where it starts.
    pub position: ComponentPosition,
}

/// What a region is to the component, which decides how its code parses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegionRole {
    /// The component's `<script>`.
    InstanceScript,
    /// A `<script module>` or `<script context="module">`.
    ModuleScript,
    /// An expression the markup evaluates. Its code is the text in `(…)`.
    Expression(ExpressionSite),
    /// Names a block binds: `{#each … as item, i}`, `{:then value}`,
    /// `{:catch error}`. Its code is an arrow function taking them.
    Binding,
    /// A snippet's parameter list. Its code is an arrow function taking them.
    Parameters,
    /// A `{@const …}` declaration. Its code is a `const` statement.
    Declaration,
    /// A `{const …}` or `{let …}` declaration tag. Its code is the tag's text
    /// as a statement.
    DeclarationTag,
}

/// Where in the markup an expression sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpressionSite {
    /// `{…}` in text.
    Text,
    /// The value of the named attribute or directive, quoted or not.
    ///
    /// Shared: one attribute may hold as many expressions as its value has
    /// room for, and each states the name.
    Attribute(Arc<str>),
    /// `{name}`, an attribute named by its own value.
    Shorthand,
    /// `{...props}`. The region holds the spread operand.
    Spread,
    /// The condition of `{#if}` or `{:else if}`.
    Condition,
    /// What `{#each}` iterates.
    EachSource,
    /// The `(key)` of a keyed `{#each}`.
    EachKey,
    /// The promise `{#await}` waits on.
    Await,
    /// The value `{#key}` watches.
    Key,
    /// `{@html …}`.
    Html,
    /// `{@attach …}` on an element or a component.
    Attach,
    /// `{@render …}`.
    Render,
    /// `{@debug …}`.
    Debug,
}

/// One region of code in a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    /// What the region is to the component.
    pub role: RegionRole,
    /// The language its code is: a script's `lang`, or
    /// [`Component::markup`] for markup.
    pub language: Language,
    /// The bytes of the component the region names.
    pub span: Range<usize>,
    /// Where those bytes start.
    pub start: ComponentPosition,
    /// The code a JavaScript or TypeScript parser reads: the region's text,
    /// inside the wrapper its role needs.
    pub code: Box<str>,
    /// How many bytes the wrapper puts before the region's text.
    prefix: usize,
}

impl RegionRole {
    /// The text before and after a region's own, so its code parses as a
    /// program.
    pub(super) fn wrapper(&self) -> (&'static str, &'static str) {
        match self {
            Self::InstanceScript | Self::ModuleScript => ("", ""),
            Self::Expression(_) => ("(", ")"),
            Self::Binding | Self::Parameters => ("(", ") => 0"),
            Self::Declaration => ("const ", ";"),
            Self::DeclarationTag => ("", ";"),
        }
    }
}

impl Region {
    /// A region of `text` at `span`, starting at `start`, wrapped for `role`.
    pub(super) fn new(
        role: RegionRole,
        language: Language,
        span: Range<usize>,
        start: ComponentPosition,
        text: &str,
    ) -> Self {
        let (prefix, suffix) = role.wrapper();
        let code = format!("{prefix}{text}{suffix}").into_boxed_str();
        Self {
            prefix: prefix.len(),
            role,
            language,
            span,
            start,
            code,
        }
    }

    /// The component position of a one-based `line` and byte `column` in
    /// [`Region::code`].
    ///
    /// Only the first line carries the wrapper's prefix; a later line of the
    /// code is a whole line of the component. A column inside the prefix maps
    /// to the region's first byte.
    pub fn locate(&self, line: usize, column: usize) -> ComponentPosition {
        match line <= 1 {
            true => ComponentPosition {
                line: self.start.line,
                column: self.start.column + column.saturating_sub(1).saturating_sub(self.prefix),
            },
            false => ComponentPosition {
                line: self.start.line + line - 1,
                column,
            },
        }
    }
}
