//! Kotlin capability detection.
//!
//! [`scan`] picks the tier: the syntax tree when this build links the grammar
//! and the source parses whole, else the line scan in [`text_tier`]. Both read
//! the tables in [`patterns`], and both answer the one source question the
//! execution-context table in [`context`] asks.

mod context;
mod headers;
mod patterns;
mod scan;
mod text_tier;

#[cfg(feature = "ts-kotlin")]
mod tree_tier;

pub(crate) use scan::analyze;
