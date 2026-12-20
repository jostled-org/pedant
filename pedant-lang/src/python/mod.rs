//! Python capability detection.
//!
//! When the `ts-python` feature is enabled, imports and call sites are read
//! from the syntax tree. This handles multi-line imports, `import X as Y`, and
//! `from X import Y`, whose names the line scan cannot follow. A build without
//! the grammar takes the line scan alone.

mod context;
mod patterns;
mod scan;
mod text_tier;
#[cfg(feature = "ts-python")]
mod tree_tier;

pub(crate) use scan::analyze;
