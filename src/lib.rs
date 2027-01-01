//! Remote MCP server for the 42 intra API, with OAuth.

pub mod clients;
pub mod config;
pub mod ft;
pub mod keyring;
pub mod oauth;
pub mod store;
pub mod tls;
pub mod tools;
pub mod util;

use axum::Router;
use oauth::{AppState, Shared};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use std::sync::Arc;

/// Build the whole HTTP application: OAuth endpoints plus the protected `/mcp` endpoint.
pub fn build_app(state: Shared) -> Router {
    let mut hosts = vec![state.cfg.public_host(), "localhost".into(), "127.0.0.1".into()];
    hosts.extend(state.cfg.extra_allowed_hosts.iter().cloned());
    let mut mcp_config = StreamableHttpServerConfig::default().with_allowed_hosts(hosts);
    mcp_config.legacy_session_mode = false;
    mcp_config.json_response = true;
    let tool_state = state.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(tools::IntraServer::new(tool_state.clone())),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );
    let protected = Router::new()
        .nest_service("/mcp", mcp)
        .layer(axum::middleware::from_fn_with_state(state.clone(), oauth::require_bearer));
    Router::new()
        .merge(oauth::routes())
        .with_state(state)
        .merge(protected)
}

pub fn new_state(cfg: config::Config, store: store::Store) -> anyhow::Result<Shared> {
    Ok(Arc::new(AppState::new(Arc::new(cfg), Arc::new(store))?))
}
