//! The one confined open: a file handle that is the file a root holds.
//!
//! Confinement answers for a path and a read answers for a handle. A path
//! resolved inside the root and then opened by name is two lookups, and a
//! directory on that path can be swapped for a link to somewhere else in
//! between, so the open lands on a file the root never held.
//!
//! One owner, because every reader that opens a confined path — the Rust and Go
//! source and manifest readers, and the code-intelligence store — would
//! otherwise each keep a copy of this rule, and the reader that kept the weaker
//! copy would be the one an outside file arrived through.
//!
//! What this proves, and on which platform.
//!
//! On Unix the open never follows a link by name. It walks the path one entry
//! at a time, each relative to the directory handle the previous step holds,
//! with `O_NOFOLLOW`. A link it meets is read and its target walked
//! explicitly, at most forty links per open, so an in-root link that lands
//! inside the root is admitted exactly as confinement admits it. The decision
//! is made from the entries the walk actually stepped through, so a swap made
//! before a step is seen by that step, and a swap made after it changes
//! nothing the walk still uses. No sequence of swaps can redirect the open.
//!
//! On Windows the standard library offers no open relative to a held directory
//! and publishes no stable file identity. The open there is by name, followed
//! by a fresh resolution that must land inside the root and match the handle's
//! creation time, last write time, length, and attributes. That catches a
//! replaced file and a component swapped before the open, but a sequence of
//! swaps timed around each lookup, or a file made to match all four, is not
//! excluded: best effort, and stated as such. Every other platform states no
//! identity at all, so every confined open there is refused rather than
//! admitted unproved.

mod error;
#[cfg(not(unix))]
mod identity;
mod open;
#[cfg(unix)]
mod walk;

pub use error::ConfinedOpenError;
pub use open::{open_confined, open_confined_stepwise};
