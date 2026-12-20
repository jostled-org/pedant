//! The check catalog: one entry per check, and the types its entries name.

mod catalog;
mod define;
mod rationale;

pub use catalog::{ALL_CHECKS, ViolationType, VisibilityDetail, lookup_rationale};
pub use define::CheckInfo;
