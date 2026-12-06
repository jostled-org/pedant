//! The identity the server states in its `initialize` answer.
//!
//! A client reads `serverInfo` to learn which server it reached. rmcp's default
//! builds that value from `env!` inside rmcp itself, so it names the transport
//! library and its release. The answer has to name this binary instead.

use crate::fixture_session;

#[test]
fn initialize_reports_pedant_mcp_name_and_version() {
    let (handshake, (), completed) = fixture_session("multi_crate", |_| Ok(()));
    let info = &handshake["result"]["serverInfo"];

    assert_eq!(
        info["name"], "pedant-mcp",
        "serverInfo must name this server, not its transport library: {handshake}"
    );
    assert_eq!(
        info["version"],
        env!("CARGO_PKG_VERSION"),
        "serverInfo must carry this server's release: {handshake}"
    );
    assert!(completed.success(), "{}", completed.transcript());
}
