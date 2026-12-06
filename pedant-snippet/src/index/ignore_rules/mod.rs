//! The repository's ignore rules: what they are read from, and what they
//! answer.

mod matcher;
mod source;

pub(crate) use matcher::IgnoreRules;
pub(crate) use source::{RuleSource, rule_source};
