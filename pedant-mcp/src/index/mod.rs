mod analyze_at;
mod config;
mod crate_index;
mod error;
mod layout;
mod lock;
mod reindex;
mod watch_plan;
mod workspace;
mod workspace_index;

pub use error::{IndexError, Unreadable};
pub use lock::{read_index, write_index};
pub(crate) use watch_plan::read_entries;
pub use watch_plan::{WatchPlan, WatchTarget};
pub use workspace::discover_workspace_root;
pub use workspace_index::{PlanScope, WorkspaceIndex};
