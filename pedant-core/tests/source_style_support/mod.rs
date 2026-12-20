//! What the style cases of Go, Python, and Bash share: a config, the one entry,
//! and the shape of a finding.

mod judge;
mod parses;
mod sites;

pub(crate) use judge::{Row, SIZE, assert_rows, configured, judged, stated, strict, timed};
pub(crate) use parses::assert_one_parse;
pub(crate) use sites::{SiteRow, assert_covers, assert_messages, assert_sites};
