//! The exit each way an MCP run can end maps to.
//!
//! rmcp states why a run ended through `QuitReason`. Only `Closed`, the client
//! reaching EOF on stdin, over a watcher that served the whole run, is the
//! shutdown the server contracts. Every other end is a server that stopped,
//! or stopped following the tree, without being asked, and it must not exit
//! zero. No outside input reaches the abnormal ends through the binary, so the
//! cases call the one mapping the binary uses, with each end built here.

use pedant_mcp::exit::{ServerStop, exit_status};
use pedant_mcp::watcher::WatcherError;
use rmcp::service::QuitReason;
use tokio::task::JoinError;

/// A real `JoinError`: the error of a task aborted before it finished.
fn aborted_task_error() -> JoinError {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a current-thread runtime starts");
    runtime.block_on(async {
        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        task.await.expect_err("an aborted task ends in a JoinError")
    })
}

#[test]
fn only_a_closed_transport_exits_cleanly() {
    assert!(
        exit_status(Ok(QuitReason::Closed), Ok(())).is_ok(),
        "EOF on stdin is the contracted shutdown"
    );

    let cancelled = exit_status(Ok(QuitReason::Cancelled), Ok(()));
    assert!(
        matches!(cancelled, Err(ServerStop::Cancelled)),
        "a cancelled run is an error exit: {cancelled:?}"
    );

    let request_task = exit_status(Ok(QuitReason::JoinError(aborted_task_error())), Ok(()));
    assert!(
        matches!(request_task, Err(ServerStop::RequestTask(_))),
        "a failed request task is an error exit: {request_task:?}"
    );

    let serve_task = exit_status(Err(aborted_task_error()), Ok(()));
    assert!(
        matches!(serve_task, Err(ServerStop::ServeTask(_))),
        "a failed serve task is an error exit: {serve_task:?}"
    );
}

#[test]
fn a_dead_watcher_is_not_a_clean_exit() {
    let closed = exit_status(Ok(QuitReason::Closed), Err(WatcherError::BackendStopped));
    assert!(
        matches!(
            closed,
            Err(ServerStop::Watcher(WatcherError::BackendStopped))
        ),
        "a clean close over a watcher that died is an error exit: {closed:?}"
    );

    let cancelled = exit_status(Ok(QuitReason::Cancelled), Err(WatcherError::BackendStopped));
    assert!(
        matches!(cancelled, Err(ServerStop::Cancelled)),
        "the transport's failure ended the run, so it is the one reported: {cancelled:?}"
    );
}
