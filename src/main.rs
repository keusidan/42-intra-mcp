use anyhow::Context;
use ft_intra_mcp::{build_app, config::Config, new_state, store::Store};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    let cfg = Config::from_env()?;
    tracing::info!(?cfg, "starting");
    let store = Store::open(Some(&cfg.data_dir))?;
    let bind = cfg.bind;
    let public = cfg.public_url.clone();
    let app = build_app(new_state(cfg, store)?);
    let listener = tokio::net::TcpListener::bind(bind).await.with_context(|| format!("bind {bind}"))?;
    tracing::info!(%bind, mcp = %format!("{public}/mcp"), "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
