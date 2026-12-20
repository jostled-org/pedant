//! The single places the Python checks judge.

use pedant_syntax::tree_sitter::{Node, node_text};

use crate::ir::IrSpan;
use crate::ir::tree::span_of;

use super::exceptions::{clause_site, passes_everything, raise_site};
use super::facts::{PythonSite, PythonSiteKind};
use super::imports::Imports;
use super::scopes::{Holder, Scopes};
use super::state::ModuleState;
use super::syntax::{bound_names, is_dotted};

/// The calls that block a thread, by the path their module gives them. A bare
/// `open` resolves only when nothing in the file binds the name, so it is the
/// builtin.
const BLOCKING: &[&str] = &[
    "open",
    "os.popen",
    "os.system",
    "requests.delete",
    "requests.get",
    "requests.head",
    "requests.options",
    "requests.patch",
    "requests.post",
    "requests.put",
    "requests.request",
    "socket.create_connection",
    "socket.getaddrinfo",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.run",
    "time.sleep",
    "urllib.request.urlopen",
];

/// A call whose meaning depends on imports the walk may not have met yet.
struct Call<'s> {
    callee: &'s str,
    span: IrSpan,
    in_coroutine: bool,
    /// Whether its arguments name an exception that catches every other.
    names_everything: bool,
}

/// The sites of one file, found as the walk meets them.
pub(super) struct Sites<'s> {
    source: &'s [u8],
    scopes: Scopes,
    imports: Imports<'s>,
    state: ModuleState<'s>,
    calls: Vec<Call<'s>>,
    found: Vec<PythonSite>,
}

impl<'s> Sites<'s> {
    pub(super) fn new(source: &'s [u8]) -> Self {
        Self {
            source,
            scopes: Scopes::default(),
            imports: Imports::default(),
            state: ModuleState::new(source),
            calls: Vec::new(),
            found: Vec::new(),
        }
    }

    /// Take in `node`, at `depth`.
    pub(super) fn visit(&mut self, node: Node<'_>, depth: usize) {
        self.close(depth);
        let at_module = self.scopes.at_module();
        if self.scopes.in_function() || at_module {
            self.state.visit(node, at_module);
        }
        match node.kind() {
            "function_definition" => self.open_function(node, depth),
            "lambda" => {
                self.scopes.open(depth, Holder::Lambda);
                self.state
                    .open_function(node.child_by_field_name("parameters"));
            }
            "class_definition" => {
                self.define(node, at_module);
                self.scopes.open(depth, Holder::Class);
            }
            "except_clause" => {
                self.scopes.open(depth, Holder::Except(self.found.len()));
                self.found.push(clause_site(node, self.source));
            }
            "raise_statement" => self.raise(node),
            "call" => self.call(node),
            "import_statement" | "import_from_statement" => {
                self.imports.add(node, self.source);
                self.bind_imported(node);
            }
            "assignment" if at_module => {
                let names = node
                    .child_by_field_name("left")
                    .into_iter()
                    .flat_map(bound_names);
                for name in names {
                    self.imports.define(node_text(name, self.source));
                }
            }
            _ => {}
        }
    }

    fn close(&mut self, depth: usize) {
        let state = &mut self.state;
        self.scopes.close(depth, |closed| {
            if matches!(closed, Holder::Function { .. } | Holder::Lambda) {
                state.close_function();
            }
        });
    }

    fn open_function(&mut self, node: Node<'_>, depth: usize) {
        self.define(node, self.scopes.at_module());
        let is_async = node.child(0).is_some_and(|first| first.kind() == "async");
        self.scopes.open(depth, Holder::Function { is_async });
        self.state
            .open_function(node.child_by_field_name("parameters"));
    }

    /// Take in the name a `def` or a `class` binds.
    fn define(&mut self, node: Node<'_>, at_module: bool) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name, self.source);
        match at_module {
            true => self.imports.define(name),
            false => self.state.bind(name),
        }
    }

    fn bind_imported(&mut self, statement: Node<'_>) {
        let mut cursor = statement.walk();
        let names: Vec<Node<'_>> = statement
            .children_by_field_name("name", &mut cursor)
            .collect();
        for name in names {
            let local = name.child_by_field_name("alias").unwrap_or(name);
            let text = node_text(local, self.source);
            self.state.bind(text.split('.').next().unwrap_or(text));
        }
    }

    fn raise(&mut self, statement: Node<'_>) {
        let Some(clause) = self.scopes.except() else {
            return;
        };
        if let Some(PythonSiteKind::Except(caught)) =
            self.found.get_mut(clause).map(|site| &mut site.kind)
        {
            caught.raises = true;
        }
        self.found.extend(raise_site(statement, self.source));
    }

    fn call(&mut self, call: Node<'_>) {
        let Some(callee) = call
            .child_by_field_name("function")
            .filter(|callee| is_dotted(*callee))
        else {
            return;
        };
        let in_coroutine = self.scopes.in_coroutine();
        let names_everything = passes_everything(call, self.source);
        if in_coroutine || names_everything {
            self.calls.push(Call {
                callee: node_text(callee, self.source),
                span: span_of(call),
                in_coroutine,
                names_everything,
            });
        }
    }

    /// Every site, in source order.
    pub(super) fn into_facts(mut self) -> Box<[PythonSite]> {
        self.close(0);
        let imports = &self.imports;
        let resolved = self.calls.iter().filter_map(|call| {
            let path = imports.resolve(call.callee)?;
            let kind = match path.as_str() {
                "contextlib.suppress" if call.names_everything => {
                    PythonSiteKind::SuppressEverything
                }
                _ if call.in_coroutine && BLOCKING.contains(&path.as_str()) => {
                    PythonSiteKind::BlockingCall
                }
                _ => return None,
            };
            Some(PythonSite {
                kind,
                span: call.span,
                detail: Box::from(call.callee),
            })
        });
        let resolved: Vec<PythonSite> = resolved.collect();
        self.found.extend(resolved);
        self.found
            .extend(self.state.into_sites().map(|(span, name)| PythonSite {
                kind: PythonSiteKind::SharedMutableState,
                span,
                detail: Box::from(name),
            }));
        self.found
            .sort_by_key(|site| (site.span.line, site.span.column));
        self.found.into_boxed_slice()
    }
}
