//! MCP server exposing pedant security and capability analysis.

/// The exit status a finished server run reports.
pub mod exit;
/// Workspace discovery, per-crate analysis caching, and incremental reindex.
pub mod index;
/// Single source of truth for MCP tool definitions, schemas, and dispatch.
pub mod registry;
/// MCP protocol handler routing `call_tool` through the tool registry.
pub mod server;
/// Tool handler implementations for security and capability queries.
pub mod tools;
/// `notify`-based file watcher reindexing every file the index holds as it
/// changes, including files in directories created after startup.
pub mod watcher;
