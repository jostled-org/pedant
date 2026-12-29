//! JavaScript and TypeScript facts, from one walk over a tree-sitter tree.
//!
//! [`extract_script`] parses a file in its [`ScriptDialect`]. It records
//! control flow depth, enclosing branches, functions, classes, and sites
//! such as an `any` type or an empty `catch`. It rejects trees that required
//! parser recovery.
//!
//! [`extract_component`] collects the same facts for a Svelte component.
//! It reads each script and markup region in its own language and maps
//! positions back to the original component. It also records directives,
//! slots, and `{@html}` tags. It reads runes in every script because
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
