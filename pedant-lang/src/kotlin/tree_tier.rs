//! The tree tier: one walk over a bound session's tree reads imports, calls,
//! declarations, and script file annotations.
//!
//! A name counts only where the tree says it is called: `ProcessBuilder` in a
//! comment or a string is not a call. An import alias binds its name for every
//! call below it, and Kotlin states its imports before any declaration, so one
//! walk in source order sees each binding before its first use.

use std::collections::BTreeMap;
use std::sync::Arc;

use pedant_syntax::tree_sitter::{Node, node_text, walk_descendants};
use pedant_types::{Capability, FindingOrigin, Language};

use super::context::Reading;
use super::patterns::{
    CLOCK_DATE, EXEC_REGISTRATIONS, EXEC_TASK, EXTERNAL, MEMBER_CALLS, NAMED_CALLS, PROCESS_BLOCKS,
    QUALIFIED_CALLS, SCRIPT_ANNOTATION_CAPABILITIES, SCRIPT_ANNOTATIONS, URL_READS, import_pattern,
    is_gradle_plugin, names, row_named,
};
use crate::sink::Sink;

/// How many links of a call chain, from its end, state its name.
///
/// The longest table row, `Runtime.getRuntime().exec`, takes four. Reading
/// every link for every call would cost a long chain its length squared.
const CHAIN_STEPS: usize = 8;

/// One walk's state: the findings, the aliases bound so far, and whether a
/// class declared a Gradle plugin.
struct Walk<'s, 'p> {
    source: &'s [u8],
    script: bool,
    sink: Sink<'p>,
    /// Alias name to the qualified name it binds.
    aliases: BTreeMap<&'s str, &'s str>,
    declares_plugin: bool,
}

/// Everything the tree under `root` states.
pub(super) fn read(root: Node<'_>, source: &[u8], path: &Arc<str>, script: bool) -> Reading {
    let mut walk = Walk {
        source,
        script,
        sink: Sink::new(path, Language::Kotlin),
        aliases: BTreeMap::new(),
        declares_plugin: false,
    };
    walk_descendants(root, |node| walk.visit(node));
    Reading {
        findings: walk.sink.into_ordered(),
        declares_plugin: walk.declares_plugin,
    }
}

impl<'s> Walk<'s, '_> {
    /// Read one node. The kinds are disjoint, so each node answers one question.
    fn visit(&mut self, node: Node<'_>) {
        match node.kind() {
            "import_header" => self.import(node),
            "file_annotation" if self.script => self.file_annotation(node),
            "function_declaration" => self.external(node),
            "class_declaration" | "object_declaration" | "companion_object" => self.plugin(node),
            "call_expression" => self.call(node),
            _ => {}
        }
    }

    fn text(&self, node: Node<'_>) -> &'s str {
        node_text(node, self.source)
    }

    /// An import: the module's capability, and the alias it binds.
    fn import(&mut self, node: Node<'_>) {
        let Some(name) = child(node, "identifier").map(|name| self.text(name)) else {
            return;
        };
        let wildcard = child(node, "wildcard_import").is_some();
        if let Some((pattern, capability)) = import_pattern(name, wildcard) {
            self.sink
                .at(node, capability, pattern, FindingOrigin::Import);
        }
        let alias = child(node, "import_alias").and_then(|alias| child(alias, "type_identifier"));
        if let Some(alias) = alias {
            self.aliases.insert(self.text(alias), name);
        }
    }

    /// `@file:DependsOn(…)` or `@file:Repository(…)` in a script, alone or in
    /// a `@file:[…]` list.
    fn file_annotation(&mut self, node: Node<'_>) {
        let source = self.source;
        let mut cursor = node.walk();
        let rows = node
            .named_children(&mut cursor)
            .filter(|part| part.kind() == "constructor_invocation")
            .filter_map(|invocation| child(invocation, "user_type"))
            .filter_map(|named| row_named(node_text(named, source), SCRIPT_ANNOTATIONS));
        for (_, evidence) in rows {
            for capability in SCRIPT_ANNOTATION_CAPABILITIES {
                self.sink
                    .at(node, capability, evidence, FindingOrigin::Attribute);
            }
        }
    }

    /// An `external` function binds native code.
    fn external(&mut self, node: Node<'_>) {
        let modifier = child(node, "modifiers").and_then(|modifiers| {
            let mut cursor = modifiers.walk();
            modifiers.named_children(&mut cursor).find(|modifier| {
                modifier.kind() == "function_modifier" && self.text(*modifier) == EXTERNAL
            })
        });
        if let Some(modifier) = modifier {
            self.sink
                .at(modifier, Capability::Ffi, EXTERNAL, FindingOrigin::CodeSite);
        }
    }

    /// Whether a class or object names `Plugin<Project>`, `Plugin<Settings>`,
    /// or `Plugin<Gradle>` among its supertypes.
    fn plugin(&mut self, node: Node<'_>) {
        // Gradle applies a class; an interface is never instantiated.
        let mut keywords = node.walk();
        if node
            .children(&mut keywords)
            .any(|part| part.kind() == "interface")
        {
            return;
        }
        let mut cursor = node.walk();
        let names_plugin = node
            .named_children(&mut cursor)
            .filter(|specifier| specifier.kind() == "delegation_specifier")
            .filter_map(supertype)
            .any(|supertype| self.is_plugin_type(supertype));
        self.declares_plugin |= names_plugin;
    }

    /// Whether one supertype is `Plugin<target>` for a Gradle target.
    fn is_plugin_type(&self, supertype: Node<'_>) -> bool {
        let mut cursor = supertype.walk();
        let name: Box<[&str]> = supertype
            .named_children(&mut cursor)
            .filter(|part| part.kind() == "type_identifier")
            .map(|part| self.text(part))
            .collect();
        let target = child(supertype, "type_arguments").map(|arguments| {
            let list = self.text(arguments);
            let inside = list.strip_prefix('<').unwrap_or(list);
            inside.strip_suffix('>').unwrap_or(inside).trim()
        });
        target.is_some_and(|target| {
            is_gradle_plugin(self.resolved(&name.join(".")), self.resolved(target))
        })
    }

    /// The qualified name `name` is an import alias of, or `name` itself.
    fn resolved<'n>(&self, name: &'n str) -> &'n str
    where
        's: 'n,
    {
        self.aliases.get(name).copied().unwrap_or(name)
    }

    /// A call: by name, or of a member. Each call states at most one row.
    fn call(&mut self, node: Node<'_>) {
        let Some(callee) = node.named_child(0) else {
            return;
        };
        let suffix = child(node, "call_suffix");
        let row = match callee.kind() {
            "simple_identifier" => self.named_call(callee, suffix),
            "navigation_expression" => self.member_call(callee, suffix),
            _ => None,
        };
        if let Some((capability, evidence)) = row {
            self.sink
                .at(node, capability, evidence, FindingOrigin::CodeSite);
        }
    }

    /// `ProcessBuilder(…)`, `Date()`, `exec { … }`, `register<Exec>(…)` in a
    /// `tasks { }` block, or an alias of one.
    fn named_call(
        &self,
        callee: Node<'_>,
        suffix: Option<Node<'_>>,
    ) -> Option<(Capability, &'static str)> {
        let path = self.path(callee)?;
        construction(&path, suffix)
            .or_else(|| process_block(&path, suffix))
            .or_else(|| self.registration(&path, suffix))
    }

    /// `System.getenv(…)`, `file.readText()`, `tasks.register<Exec>(…)`,
    /// `execOperations.exec { … }`.
    fn member_call(
        &self,
        callee: Node<'_>,
        suffix: Option<Node<'_>>,
    ) -> Option<(Capability, &'static str)> {
        let receiver = callee.named_child(0)?;
        let member = child(callee, "navigation_suffix")
            .and_then(|navigation| child(navigation, "simple_identifier"))
            .map(|name| self.text(name))?;
        let qualified = self.path(callee).and_then(|path| {
            row_named(&path, QUALIFIED_CALLS)
                .map(|(pattern, capability)| (capability, pattern))
                .or_else(|| construction(&path, suffix))
        });
        let registration = self.registration(member, suffix);
        let url_read = URL_READS
            .iter()
            .find(|&&(name, _)| name == member && self.is_url(receiver))
            .map(|&(_, evidence)| (Capability::Network, evidence));
        let any_receiver = MEMBER_CALLS
            .iter()
            .find(|&&(name, _)| name == member)
            .map(|&(name, capability)| (capability, name));
        qualified
            .or(registration)
            .or(url_read)
            .or(any_receiver)
            .or_else(|| process_block(member, suffix))
    }

    /// A task registration of type `Exec`: `register<Exec>` or `create<Exec>`,
    /// with or without a receiver.
    fn registration(
        &self,
        member: &str,
        suffix: Option<Node<'_>>,
    ) -> Option<(Capability, &'static str)> {
        EXEC_REGISTRATIONS
            .iter()
            .find(|&&(name, _)| name == member && suffix.is_some_and(|s| self.registers_exec(s)))
            .map(|&(_, evidence)| (Capability::ProcessExec, evidence))
    }

    /// Whether a call's type arguments name the `Exec` task type.
    fn registers_exec(&self, suffix: Node<'_>) -> bool {
        child(suffix, "type_arguments").is_some_and(|arguments| {
            let mut cursor = arguments.walk();
            arguments
                .named_children(&mut cursor)
                .any(|argument| names(self.text(argument), EXEC_TASK))
        })
    }

    /// Whether a receiver is visibly a URL: `URL(…)` or `….toURL()`.
    fn is_url(&self, receiver: Node<'_>) -> bool {
        receiver.kind() == "call_expression"
            && receiver
                .named_child(0)
                .and_then(|callee| self.path(callee))
                .is_some_and(|path| names(&path, "URL") || names(&path, "toURL"))
    }

    /// The qualified name an expression states, with its head alias resolved:
    /// `Sys.getenv` under `import java.lang.System as Sys` is
    /// `java.lang.System.getenv`. A call along the chain reads as `()`.
    ///
    /// A chain longer than [`CHAIN_STEPS`] states only its end, which is all a
    /// table row can match. `None` for an expression that is not a chain of
    /// names and calls.
    fn path(&self, node: Node<'_>) -> Option<String> {
        let mut head = node;
        let mut tail = String::new();
        for _ in 0..CHAIN_STEPS {
            match head.kind() {
                "simple_identifier" => {
                    return Some(self.resolved(self.text(head)).to_owned() + &tail);
                }
                "navigation_expression" => {
                    let member = child(head, "navigation_suffix")
                        .and_then(|navigation| child(navigation, "simple_identifier"))?;
                    tail = format!(".{}{tail}", self.text(member));
                }
                "call_expression" => tail.insert_str(0, "()"),
                _ => return None,
            }
            head = head.named_child(0)?;
        }
        Some(tail.strip_prefix('.').unwrap_or(&tail).to_owned())
    }
}

/// A constructor or DSL call by name, or `Date()` with no argument.
fn construction(path: &str, suffix: Option<Node<'_>>) -> Option<(Capability, &'static str)> {
    let (date, evidence) = CLOCK_DATE;
    let clock = (names(path, date) && suffix.is_some_and(is_bare))
        .then_some((Capability::SystemTime, evidence));
    row_named(path, NAMED_CALLS)
        .map(|(name, capability)| (capability, name))
        .or(clock)
}

/// Gradle's `exec { … }` or `javaexec { … }`, with or without a receiver: a
/// build injects `ExecOperations` under any name. The lambda is the only
/// argument; `exec("SELECT 1") { … }` is a database call.
fn process_block(name: &str, suffix: Option<Node<'_>>) -> Option<(Capability, &'static str)> {
    PROCESS_BLOCKS
        .iter()
        .find(|&&block| block == name && suffix.is_some_and(is_block))
        .map(|&block| (Capability::ProcessExec, block))
}

/// The type one supertype entry names: `T`, `T()`, or `T by expression`.
fn supertype(specifier: Node<'_>) -> Option<Node<'_>> {
    ["constructor_invocation", "explicit_delegation"]
        .into_iter()
        .find_map(|form| child(specifier, form))
        .map_or_else(
            || child(specifier, "user_type"),
            |form| child(form, "user_type"),
        )
}

/// Whether a call suffix passes a trailing lambda.
fn has_lambda(suffix: Node<'_>) -> bool {
    child(suffix, "annotated_lambda").is_some()
}

/// Whether a call suffix passes a trailing lambda and nothing else.
fn is_block(suffix: Node<'_>) -> bool {
    has_lambda(suffix) && child(suffix, "value_arguments").is_none()
}

/// Whether a call suffix passes nothing at all: `()`.
fn is_bare(suffix: Node<'_>) -> bool {
    !has_lambda(suffix)
        && child(suffix, "value_arguments")
            .is_some_and(|arguments| arguments.named_child_count() == 0)
}

/// The first direct child of `node` of `kind`.
///
/// fwcd's grammar states almost no field names, so a node's parts are read by
/// kind.
fn child<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|part| part.kind() == kind)
}
