//! Svelte components: the JavaScript and TypeScript a component holds.
//!
//! [`component`] parses a `.svelte` file with the Svelte grammar and states
//! its regions: the instance and module scripts, and every piece of markup
//! raw text, each with the role that decides how it parses. A region carries
//! the code a JavaScript or TypeScript parser reads and maps a position in that
//! code back to the component, so a consumer analyzes a region as a script and
//! reports where the author wrote it.
//!
//! The markup's own facts that no region holds, its directives, its element
//! names, and its literal attribute values, are listed beside the regions.

mod depth;
mod error;
mod extract;
mod lexer;
mod model;
mod position;
mod split;
mod view;

pub use error::ComponentError;
pub use extract::component;
pub use model::{Component, ComponentPosition, ExpressionSite, Region, RegionRole, TemplateText};
