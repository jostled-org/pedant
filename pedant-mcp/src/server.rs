use std::future;
use std::sync::{Arc, RwLock};

use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, Implementation, ListToolsResult, ServerCapabilities,
    ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer};

use crate::index::{WorkspaceIndex, read_index};
use crate::registry;
use crate::tools;

/// MCP protocol handler backed by a shared, incrementally-updated workspace index.
pub struct PedantServer {
    index: Arc<RwLock<WorkspaceIndex>>,
}

impl PedantServer {
    /// Wrap a shared index for use as an MCP server.
    pub fn new(index: Arc<RwLock<WorkspaceIndex>>) -> Self {
        Self { index }
    }
}

impl ServerHandler for PedantServer {
    /// Advertise the tools, under this binary's own name.
    ///
    /// The server info is stated here rather than left to rmcp's default.
    /// `Implementation::from_build_env` reads `CARGO_CRATE_NAME` and
    /// `CARGO_PKG_VERSION`, and those expand where rmcp is compiled, not where
    /// it is used, so the default names the transport library and its release.
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
        )
    }

    fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, rmcp::ErrorData>> + Send + '_ {
        let tools = registry::all_tools().to_vec();
        future::ready(Ok(ListToolsResult::with_all_items(tools)))
    }

    /// Answer one tool call from the shared index.
    ///
    /// A lock poisoned by a panicking watcher update is recovered here as
    /// anywhere else: the index is rebuilt from disk and the call is answered
    /// from that. Only a rebuild that fails turns the call into an error.
    fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CallToolResponse, rmcp::ErrorData>> + Send + '_ {
        let result = match read_index(&self.index) {
            Ok(index) => registry::dispatch(&request.name, request.arguments.as_ref(), &index),
            Err(error) => {
                tools::error_result(format!("internal error: the index is unavailable: {error}"))
            }
        };
        future::ready(Ok(result.into()))
    }
}
