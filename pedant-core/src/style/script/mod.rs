//! Style checks over JavaScript and TypeScript facts.
//!
//! A check that judges the same thing in Rust reuses that check's code and
//! config: depth, `else` chains, parameters, body length, file length, and
//! method count. The rest judge what Rust has no word for, and each has its
//! own switch, off by default.

mod dispatch;
mod nesting;
mod sites;
mod size;

pub use dispatch::check_script;
