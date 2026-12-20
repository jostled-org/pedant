//! The shapes that the facts of every language read from a tree-sitter tree
//! share: a callable, a type and its methods, and a site that one check judges.

mod callable;
mod method_owner;
mod site;

pub use callable::Callable;
pub(super) use callable::signatures;
pub use method_owner::MethodOwner;
pub use site::Site;
