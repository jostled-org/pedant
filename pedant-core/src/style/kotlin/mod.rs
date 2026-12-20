//! Style checks over Kotlin facts.
//!
//! A check that judges the same thing in Rust reuses that check's code, config,
//! and judge: depth, nested branches, `else` chains, parameters, body length,
//! file length, method count, and mixed concerns. There, only the messages name
//! Kotlin's own constructs. The rest judge what Rust has no word for, and each
//! has its own switch, off by default.

mod dispatch;
mod extent;
mod sites;

pub use dispatch::check_kotlin;
