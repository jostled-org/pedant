//! Shared helpers for semantic analysis submodules.
//!
//! Contains the file parsing preamble (`with_parsed_file`) and utility
//! functions used across multiple detection domains.

mod analysis;
mod context;
mod file;
mod identity;
mod prelude;
mod sinks;
mod spans;

pub(super) use analysis::lock_receiver_name;
pub(super) use context::*;
pub(super) use file::*;
pub(super) use identity::{Callee, FnTarget};
pub(super) use sinks::{call_capability, is_network_state};
pub(super) use spans::FnSpans;
