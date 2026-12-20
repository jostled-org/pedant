//! Style checks over Go facts.
//!
//! A check that judges the same thing in Rust reuses that check's code, config,
//! and judge: depth, nested `if`s, `else` chains, parameters, body length, file
//! length, and method count. There, only the messages name Go's own constructs.
//! The rest judge what Rust has no word for, and each has its own switch, off
//! by default.

mod dispatch;
mod sites;

pub use dispatch::check_go;
