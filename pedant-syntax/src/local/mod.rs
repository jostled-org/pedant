//! Owned source facts for bounded local navigation.
#[cfg(feature = "_ts_generic")]
mod calls;
#[cfg(feature = "_ts_generic")]
mod collect;
mod facts;
#[cfg(feature = "_ts_generic")]
mod imports;
#[cfg(feature = "_ts_generic")]
pub use collect::facts;
pub use facts::{Binding, Call, Declaration, FileFacts, Import, Site};
