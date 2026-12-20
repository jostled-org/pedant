//! Kotlin: which grammar nodes state a structure, and what they state.
//!
//! The one place a Kotlin node kind is written down for the structure contract.
//! It is reached only through [`crate::structure::recognize::Recognizer`], so the structure
//! walk and the enclosing-unit recognizer read the same rows.
//!
//! A Kotlin row reads a declaration's context as well as its kind. A `fun` in
//! a class body is a method and a `fun` in a file is a function. A `fun` in a
//! function body, an initializer, or an object literal is local, and so is
//! every member of a local or anonymous class: none of them states a structure.

use pedant_types::StructureKind;

use crate::structure::recognize::{Recognized, extent};
use crate::tree_sitter::Node;

/// Where one declaration sits, which decides what it states.
#[derive(Clone, Copy)]
enum Context {
    /// A direct child of the file.
    File,
    /// A member of a named class, object, interface, or companion object that
    /// is itself a structure.
    Member,
}

/// What one open node makes of a node directly in it.
#[derive(Clone, Copy)]
enum Scope {
    /// The file: a declaration in it is a structure.
    File,
    /// A class, object, or companion that is a structure.
    Owner,
    /// The body of an [`Owner`](Self::Owner): a declaration in it is a member.
    Body,
    /// Anything else. A function body, an initializer, and an object literal
    /// make everything inside them local or anonymous, at any depth.
    Closed,
}

impl Scope {
    /// The scope a node of `kind` opens inside `holder`.
    ///
    /// A body counts only under an owner, and an owner only under the file or
    /// another body, so one closed scope closes every scope inside it.
    fn opened(holder: Option<Self>, kind: &str) -> Self {
        match (holder, kind) {
            (_, "source_file") => Self::File,
            (
                Some(Self::File | Self::Body),
                "class_declaration" | "object_declaration" | "companion_object",
            ) => Self::Owner,
            (Some(Self::Owner), "class_body" | "enum_class_body") => Self::Body,
            _ => Self::Closed,
        }
    }

    /// The context of a declaration directly in this scope, or `None` when it
    /// is local or anonymous.
    fn context(self) -> Option<Context> {
        match self {
            Self::File => Some(Context::File),
            Self::Body => Some(Context::Member),
            Self::Owner | Self::Closed => None,
        }
    }
}

/// The scope of each open node of one walk, the node under visit last.
#[derive(Default)]
pub(crate) struct Scopes(Vec<Scope>);

impl Scopes {
    /// Leave every node at `depth` or below, and open one of `kind` there.
    pub(crate) fn enter(&mut self, kind: &str, depth: usize) {
        self.0.truncate(depth);
        let scope = Scope::opened(self.0.last().copied(), kind);
        self.0.push(scope);
    }

    /// The scope that holds the node under visit.
    fn holder(&self) -> Option<Scope> {
        self.0.iter().rev().nth(1).copied()
    }
}

/// The structure `node` states, if any. `parent` holds it, and `scopes` was
/// walked down to it.
pub(crate) fn recognize<'tree>(
    node: Node<'tree>,
    parent: Node<'tree>,
    scopes: &Scopes,
) -> Option<Recognized<'tree>> {
    let context = scopes.holder().and_then(Scope::context);
    match node.kind() {
        // The package's extent is its name, as Go's package clause is.
        "package_header" => {
            let name = child_of_kind(node, "identifier")?;
            Some(whole(name, StructureKind::Package, Some(name), true))
        }
        "class_declaration" => {
            context.map(|_| whole(node, class_kind(node), type_name(node), true))
        }
        "object_declaration" | "companion_object" => {
            context.map(|_| whole(node, StructureKind::Class, type_name(node), true))
        }
        "type_alias" => {
            context.map(|_| whole(node, StructureKind::TypeAlias, type_name(node), true))
        }
        "function_declaration" => context.map(|context| function(node, context)),
        "property_declaration" => context.and_then(|context| property(node, parent, context)),
        _ => None,
    }
}

/// A `fun` in a body is a method of that body's class; one in a file is a
/// function, extension or not.
///
/// An interface or abstract member states a signature with no body, so its
/// text is not a unit a caller can be handed.
fn function(node: Node<'_>, context: Context) -> Recognized<'_> {
    let kind = match context {
        Context::File => StructureKind::Function,
        Context::Member => StructureKind::Method,
    };
    let body = child_of_kind(node, "function_body").is_some();
    whole(node, kind, child_of_kind(node, "simple_identifier"), body)
}

/// A property in a body is a field; one in a file is a constant when `const`
/// and a variable otherwise.
///
/// Its text runs through the accessors written on the lines after it. The
/// grammar ends a property at the newline before `get` or `set` and states
/// each accessor as the property's next sibling, so the node alone stops short
/// of the code the property declares.
///
/// A destructuring declaration (`val (a, b) = pair`) binds several names, so
/// no one row can name it, and it states no structure.
fn property<'tree>(
    node: Node<'tree>,
    parent: Node<'tree>,
    context: Context,
) -> Option<Recognized<'tree>> {
    let variable = child_of_kind(node, "variable_declaration")?;
    let kind = match (context, is_const(node)) {
        (Context::Member, _) => StructureKind::Field,
        (Context::File, true) => StructureKind::Constant,
        (Context::File, false) => StructureKind::Variable,
    };
    let name = child_of_kind(variable, "simple_identifier");
    let (bytes, lines) = extent(node, last_accessor(node, parent).unwrap_or(node));
    Some(Recognized {
        kind,
        bytes,
        lines,
        name,
        body: true,
    })
}

/// The last accessor in the run of siblings that follows a property.
///
/// Comments between a property and its accessors belong to neither, so they
/// are passed over; any other node ends the run. A cursor steps there from the
/// property, because a sibling lookup walks down from the root. It searches for
/// the property rather than for what follows it: the grammar hides a semicolon
/// after a property, and a byte search that meets a hidden node finds nothing.
fn last_accessor<'tree>(property: Node<'_>, parent: Node<'tree>) -> Option<Node<'tree>> {
    let mut cursor = parent.walk();
    cursor.goto_first_child_for_byte(property.start_byte())?;
    let mut last = None;
    while cursor.goto_next_sibling() {
        let sibling = cursor.node();
        match sibling.kind() {
            "getter" | "setter" => last = Some(sibling),
            "line_comment" | "multiline_comment" => {}
            _ => break,
        }
    }
    last
}

/// What one `class_declaration` declares: an interface or an enum by its
/// keyword, and a class otherwise.
///
/// The keyword rather than the body, because `enum class E` with no body is
/// still an enum.
fn class_kind(node: Node<'_>) -> StructureKind {
    match (
        has_child_of_kind(node, "interface"),
        has_child_of_kind(node, "enum"),
    ) {
        (true, _) => StructureKind::Interface,
        (false, true) => StructureKind::Enum,
        (false, false) => StructureKind::Class,
    }
}

/// Whether a property carries the `const` modifier.
fn is_const(node: Node<'_>) -> bool {
    child_of_kind(node, "modifiers").is_some_and(|modifiers| {
        child_of_kind(modifiers, "property_modifier")
            .is_some_and(|modifier| has_child_of_kind(modifier, "const"))
    })
}

/// The name a class, object, companion, or type alias states, if any.
fn type_name(node: Node<'_>) -> Option<Node<'_>> {
    child_of_kind(node, "type_identifier")
}

/// One structure covering exactly `node`.
///
/// Kotlin states every modifier and annotation inside the declaration node, so
/// no widening is needed: the node's own extent is the declaration's text.
fn whole<'tree>(
    node: Node<'tree>,
    kind: StructureKind,
    name: Option<Node<'tree>>,
    body: bool,
) -> Recognized<'tree> {
    let (bytes, lines) = extent(node, node);
    Recognized {
        kind,
        bytes,
        lines,
        name,
        body,
    }
}

/// The first direct child of `node` of `kind`, named or not.
///
/// fwcd's grammar states almost no field names, so a declaration's parts are
/// read by kind. Direct children only: an extension receiver's type and a
/// default value's identifier sit deeper and must not name the declaration.
fn child_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find(|child| child.kind() == kind)
}

/// Whether `node` has a direct child of `kind`.
fn has_child_of_kind(node: Node<'_>, kind: &str) -> bool {
    child_of_kind(node, kind).is_some()
}
