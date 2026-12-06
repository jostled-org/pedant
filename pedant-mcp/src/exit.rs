use rmcp::service::QuitReason;
use thiserror::Error;
use tokio::task::JoinError;

use crate::watcher::WatcherError;

/// Why a server run ended other than by its client closing the transport.
#[derive(Debug, Error)]
pub enum ServerStop {
    /// The task serving the transport ended abnormally.
    #[error("the MCP server task failed: {0}")]
    ServeTask(#[source] JoinError),
    /// The server was cancelled before its client disconnected.
    #[error("the MCP server was cancelled before the client disconnected")]
    Cancelled,
    /// A task the server spawned to send a message ended abnormally.
    #[error("an MCP server task failed: {0}")]
    RequestTask(#[source] JoinError),
    /// The server stopped for a reason this build does not name.
    ///
    /// `rmcp::service::QuitReason` is `#[non_exhaustive]`, so a reason added
    /// by a later release arrives here and is reported rather than read as a
    /// clean shutdown.
    #[error("the MCP server stopped unexpectedly: {0}")]
    Unexpected(Box<str>),
    /// The transport closed cleanly, but the file watcher did not serve the
    /// whole run, so some answers came from a tree that had moved on.
    #[error("the file watcher failed during the run: {0}")]
    Watcher(#[source] WatcherError),
}

/// The exit one finished server run reports, from what waiting on the
/// transport returned and how the watcher stopped.
///
/// Only a closed transport over a watcher that served the whole run is the
/// contract's shutdown: the client reached EOF on stdin. Every other end means
/// the server stopped, or stopped following the tree, without being asked, so
/// the operator reads why instead of a silent zero exit. A transport failure is
/// reported before a watcher failure, because it ended the run.
pub fn exit_status(
    waited: Result<QuitReason, JoinError>,
    watched: Result<(), WatcherError>,
) -> Result<(), ServerStop> {
    let transport = match waited {
        Ok(QuitReason::Closed) => Ok(()),
        Ok(QuitReason::Cancelled) => Err(ServerStop::Cancelled),
        Ok(QuitReason::JoinError(failure)) => Err(ServerStop::RequestTask(failure)),
        Ok(other) => Err(ServerStop::Unexpected(format!("{other:?}").into())),
        Err(failure) => Err(ServerStop::ServeTask(failure)),
    };
    transport.and(watched.map_err(ServerStop::Watcher))
}
