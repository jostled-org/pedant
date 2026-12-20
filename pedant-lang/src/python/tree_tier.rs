//! What the Python syntax tree finds: imports, and calls through the names
//! they bind.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use pedant_syntax::tree_sitter::{Node, ParsedSyntax, node_text};
use pedant_types::{Capability, CapabilityFinding, FindingOrigin, Language, SourceLocation};

use super::patterns::{
    BUILTINS, CALL_SITE_PATTERNS, CLOCK_PATTERNS, DYNAMIC_CODE_PATTERNS, MODULE_KEYWORD, Row,
    import_pattern, is_build_module, loads_a_named_module,
};
use super::text_tier;
use crate::held::walk_held;

/// The most segments a name in any table has, so no longer name is read whole
/// at every link of its chain.
const MAX_SEGMENTS: usize = 3;

/// What the names of one file stand for.
#[derive(Default)]
struct Names {
    /// `import X as Y`: `Y` is the module `X`.
    modules: BTreeMap<Box<str>, Box<str>>,
    /// `from X import Y as Z`: `Z` is `X.Y`.
    members: BTreeMap<Box<str>, Box<str>>,
    /// The functions and classes the file defines outside a class body, each
    /// with the bytes of the scope it binds in: the function that holds it, or
    /// the whole file. One of them hides a builtin of its name there.
    defined: BTreeMap<Box<str>, Vec<Range<usize>>>,
    /// Whether the file imports the build library.
    imports_build_module: bool,
}

impl Names {
    /// What the written name `dotted` stands for at byte `at`, or `None` for a
    /// name the file defines in a scope that holds `at`.
    fn resolve(&self, dotted: &str, at: usize) -> Option<Box<str>> {
        let (head, rest) = match dotted.split_once('.') {
            Some((head, rest)) => (head, Some(rest)),
            None => (dotted, None),
        };
        let stands_for = match (
            self.members.get(head).or_else(|| self.modules.get(head)),
            self.defined
                .get(head)
                .is_some_and(|scopes| scopes.iter().any(|scope| scope.contains(&at))),
        ) {
            (Some(bound), _) => bound.as_ref(),
            (None, false) => head,
            (None, true) => return None,
        };
        let whole = match rest {
            Some(rest) => format!("{stands_for}.{rest}"),
            None => stands_for.to_owned(),
        };
        Some(Box::from(whole.strip_prefix(BUILTINS).unwrap_or(&whole)))
    }
}

/// Detect every import and call the tree states, and say whether the file
/// imports the build library.
pub(super) fn detect(
    path: &Arc<str>,
    parsed: &ParsedSyntax<'_>,
    source: &str,
    findings: &mut Vec<CapabilityFinding>,
) -> bool {
    let bytes = source.as_bytes();
    let root = parsed.root();

    let mut names = Names::default();
    walk_held(root, |node, holders| {
        read_name(node, holders, bytes, path, findings, &mut names);
    });

    let before_calls = findings.len();
    text_tier::detect_shared_calls(path, source, findings);
    let scanned: BTreeSet<(usize, usize, Capability)> =
        findings[before_calls..].iter().map(site_key).collect();

    let mut found = Vec::new();
    walk_held(root, |node, holders| {
        read_site(node, holders, bytes, path, &names, &mut found);
    });
    // The line scan already reported a call written as its row is.
    findings.extend(
        found
            .into_iter()
            .filter(|finding| !scanned.contains(&site_key(finding))),
    );
    names.imports_build_module
}

fn site_key(finding: &CapabilityFinding) -> (usize, usize, Capability) {
    (
        finding.location.line,
        finding.location.column,
        finding.capability,
    )
}

/// Record what one import binds or one definition hides.
fn read_name(
    node: Node<'_>,
    holders: &[Node<'_>],
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
    names: &mut Names,
) {
    match node.kind() {
        "import_statement" => read_import(node, source, path, findings, names),
        "import_from_statement" => read_from_import(node, source, path, findings, names),
        "function_definition" | "class_definition" if !is_member(holders) => {
            read_definition(node, holders, source, names);
        }
        _ => {}
    }
}

/// Record the name one definition binds, in the scope it binds it.
fn read_definition(definition: Node<'_>, holders: &[Node<'_>], source: &[u8], names: &mut Names) {
    let Some(name) = definition.child_by_field_name("name") else {
        return;
    };
    names
        .defined
        .entry(Box::from(node_text(name, source)))
        .or_default()
        .push(binding_scope(holders));
}

/// The bytes of the scope a definition held by `holders` binds its name in:
/// the nearest function that holds it, or the whole file.
fn binding_scope(holders: &[Node<'_>]) -> Range<usize> {
    holders
        .iter()
        .rev()
        .find(|holder| holder.kind() == "function_definition")
        .map_or(0..usize::MAX, Node::byte_range)
}

/// Whether a definition held by `holders` sits directly in a class body, where
/// its name binds no bare call.
fn is_member(holders: &[Node<'_>]) -> bool {
    holders
        .iter()
        .rev()
        .map(Node::kind)
        .find(|kind| !matches!(*kind, "decorated_definition" | "block"))
        == Some("class_definition")
}

/// `import X` or `import X as Y`.
fn read_import(
    statement: Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
    names: &mut Names,
) {
    let mut cursor = statement.walk();
    for child in statement.named_children(&mut cursor) {
        let Some((module, alias)) = imported(child, source) else {
            continue;
        };
        if let Some(alias) = alias {
            names.modules.insert(Box::from(alias), Box::from(module));
        }
        read_module(module, statement, path, findings, names);
    }
}

/// `from X import Y` or `from X import Y as Z`.
fn read_from_import(
    statement: Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
    names: &mut Names,
) {
    let Some(module) = statement.child_by_field_name("module_name") else {
        return;
    };
    let module = node_text(module, source);
    let mut cursor = statement.walk();
    for child in statement.children_by_field_name("name", &mut cursor) {
        let Some((member, alias)) = imported(child, source) else {
            continue;
        };
        names.members.insert(
            Box::from(alias.unwrap_or(member)),
            format!("{module}.{member}").into_boxed_str(),
        );
    }
    read_module(module, statement, path, findings, names);
}

/// The name one import clause states, and the alias it gives it.
fn imported<'s>(clause: Node<'_>, source: &'s [u8]) -> Option<(&'s str, Option<&'s str>)> {
    match clause.kind() {
        "dotted_name" => Some((node_text(clause, source), None)),
        "aliased_import" => {
            let name = clause.child_by_field_name("name")?;
            let alias = clause.child_by_field_name("alias");
            Some((
                node_text(name, source),
                alias.map(|alias| node_text(alias, source)),
            ))
        }
        _ => None,
    }
}

/// Report the module an import statement names, if a row names it.
fn read_module(
    module: &str,
    statement: Node<'_>,
    path: &Arc<str>,
    findings: &mut Vec<CapabilityFinding>,
    names: &mut Names,
) {
    names.imports_build_module |= is_build_module(module);
    if let Some((pattern, capability)) = import_pattern(module) {
        findings.push(finding(
            statement,
            path,
            capability,
            pattern,
            FindingOrigin::Import,
        ));
    }
}

/// Report one call or use whose name stands for a row.
fn read_site(
    node: Node<'_>,
    holders: &[Node<'_>],
    source: &[u8],
    path: &Arc<str>,
    names: &Names,
    found: &mut Vec<CapabilityFinding>,
) {
    match node.kind() {
        "call" => read_call(node, source, path, names, found),
        "attribute" => read_use(node, source, path, names, found),
        "identifier" if is_use(node, holders) => read_use(node, source, path, names, found),
        _ => {}
    }
}

fn read_use(
    name: Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    names: &Names,
    found: &mut Vec<CapabilityFinding>,
) {
    let row = dotted(name, source)
        .and_then(|written| names.resolve(written, name.start_byte()))
        .and_then(|whole| row_of(&whole, false));
    found.extend(row.map(|&(_, capability, evidence)| {
        finding(name, path, capability, evidence, FindingOrigin::CodeSite)
    }));
}

fn read_call(
    call: Node<'_>,
    source: &[u8],
    path: &Arc<str>,
    names: &Names,
    found: &mut Vec<CapabilityFinding>,
) {
    let Some(written) = call
        .child_by_field_name("function")
        .and_then(|function| dotted(function, source))
    else {
        return;
    };
    let Some(name) = names.resolve(written, call.start_byte()) else {
        return;
    };
    let row = row_of(&name, true).filter(|&&(_, _, evidence)| {
        !loads_a_named_module(evidence) || computes_its_module(call, source)
    });
    found.extend(row.map(|&(_, capability, evidence)| {
        finding(call, path, capability, evidence, FindingOrigin::CodeSite)
    }));

    // The module itself may also carry a capability: `r.get()` where `r` is
    // `requests` yields Network from the import, not just the call site.
    let module = written
        .split_once('.')
        .filter(|(_, method)| !method.contains('.'))
        .and_then(|(head, _)| names.modules.get(head))
        .and_then(|module| import_pattern(module));
    found.extend(
        module.map(|(_, capability)| {
            finding(call, path, capability, written, FindingOrigin::CodeSite)
        }),
    );
}

/// Whether an import call's module is anything but one plain string, given
/// first or as `name=`.
fn computes_its_module(call: Node<'_>, source: &[u8]) -> bool {
    let first = call
        .child_by_field_name("arguments")
        .and_then(|arguments| arguments.named_child(0))
        .and_then(|argument| match argument.kind() {
            "keyword_argument" => argument
                .child_by_field_name("name")
                .filter(|name| node_text(*name, source) == MODULE_KEYWORD)
                .and_then(|_| argument.child_by_field_name("value")),
            _ => Some(argument),
        });
    !first.is_some_and(|argument| {
        let mut cursor = argument.walk();
        argument.kind() == "string"
            && !argument
                .named_children(&mut cursor)
                .any(|part| part.kind() == "interpolation")
    })
}

/// Whether a bare name is read here: not a part of a longer name, and not a
/// name an import, a definition, or a keyword argument gives.
fn is_use(name: Node<'_>, holders: &[Node<'_>]) -> bool {
    holders.last().is_some_and(|holder| match holder.kind() {
        "attribute" => holder.child_by_field_name("object") == Some(name),
        "keyword_argument" | "function_definition" | "class_definition" => {
            holder.child_by_field_name("name") != Some(name)
        }
        "dotted_name" | "aliased_import" => false,
        _ => true,
    })
}

/// The text of a plain dotted name, if it is short enough to be in a table.
fn dotted<'s>(name: Node<'_>, source: &'s [u8]) -> Option<&'s str> {
    let mut head = name;
    for _ in 0..MAX_SEGMENTS {
        match head.kind() {
            "identifier" => return Some(node_text(name, source)),
            "attribute" => head = head.child_by_field_name("object")?,
            _ => return None,
        }
    }
    None
}

/// The row a whole name is, as a call or as a use.
fn row_of(name: &str, called: bool) -> Option<&'static Row> {
    [CALL_SITE_PATTERNS, CLOCK_PATTERNS, DYNAMIC_CODE_PATTERNS]
        .into_iter()
        .flatten()
        .find(|(pattern, _, _)| match pattern.strip_suffix('(') {
            Some(callee) => called && callee == name,
            None => !called && *pattern == name,
        })
}

fn finding(
    node: Node<'_>,
    path: &Arc<str>,
    capability: Capability,
    evidence: &str,
    origin: FindingOrigin,
) -> CapabilityFinding {
    let start = node.start_position();
    CapabilityFinding {
        capability,
        location: SourceLocation {
            file: Arc::clone(path),
            line: start.row + 1,
            column: start.column + 1,
        },
        evidence: Arc::from(evidence),
        origin: Some(origin),
        language: Some(Language::Python),
        execution_context: None,
        reachable: None,
    }
}
