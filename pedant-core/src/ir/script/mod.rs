//! JavaScript and TypeScript facts, from one walk over a tree-sitter tree.
//!
//! [`extract_script`](crate::ir::script::extract_script) parses a source in
//! its [`ScriptDialect`](crate::ir::script::ScriptDialect) and reads, in
//! one pass, what the script checks judge: control flow with its depth and
//! enclosing branch, functions, classes, and single sites such as an `any`
//! type or an empty `catch`. It refuses a tree the parser had to recover, so
//! no check ever judges code the parser guessed at.
//!
//! [`extract_component`](crate::ir::script::extract_component) states the
//! same facts for a Svelte component: each region of its scripts and markup is
//! read in its own language, every position moves back to where the author
//! wrote it, and the component's own constructs, its directives, slots, and
//! `{@html}` tags, join the sites. Runes are read in every script, because
//! `$state` means the same in a `.svelte.ts` module as in a component.
//!
//! These are facts, not opinions: no type here knows a threshold or a switch.

mod around;
mod callables;
mod component;
mod dialect;
mod error;
mod extract;
mod facts;
mod legacy;
mod nesting;
mod runes;
mod sites;
mod syntax;

pub use component::extract_component;
pub use dialect::ScriptDialect;
pub use error::ScriptParseError;
pub use extract::extract_script;
pub use facts::{
    ScriptBranch, ScriptClass, ScriptControlFlow, ScriptControlKind, ScriptFacts, ScriptFunction,
    ScriptSite, ScriptSiteKind,
};
