//! JavaScript and TypeScript capability detection.
//!
//! [`scan`] picks the tier: the syntax tree when this build links the
//! grammar and the parser returns a tree, else the line scan. Both tiers read
//! the module and call tables in [`patterns`]. The tree tier reads call sites,
//! constructors, and member reads from the tree in [`sites`], and follows `fs`
//! bindings to their write calls in [`fs_writes`]; the text tier cannot tell a
//! call from a comment, so it is the fallback, not a peer.

mod patterns;
mod scan;
mod text_tier;

#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
mod fs_writes;
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
mod sink;
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
mod sites;
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
mod tree_tier;

pub(crate) use scan::{analyze, analyze_text};
