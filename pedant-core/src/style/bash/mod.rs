//! Style checks over Bash facts.
//!
//! A check that judges the same thing in Rust reuses that check's code, config,
//! and judge: depth, nested branches, `else` chains, parameters, body length,
//! and file length. There, only the messages name Bash's own constructs. The
//! rest judge what Rust has no word for, and each has its own switch, off by
//! default.

mod dispatch;
mod sites;

pub use dispatch::check_bash;
