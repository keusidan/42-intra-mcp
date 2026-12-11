use anyhow::Context;
use ft_intra_mcp::{build_app, config::Config, keyring, new_state, store::Store};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// 42 credentials, in order: `FT_UID` / `FT_SECRET`, systemd credentials
/// (`$CREDENTIALS_DIRECTORY/ft_uid` and `ft_secret`, e.g. from `LoadCredentialEncrypted=`),
/// then the keyring.
async fn credentials() -> anyhow::Result<(String, String)> {
    if let Some(c) = Config::credentials_from_env() {
        tracing::info!(source = "env", "42 credentials loaded");
        return Ok(c);
    }
    if let Some(c) = Config::credentials_from_systemd()? {
        tracing::info!(source = "systemd-credentials", "42 credentials loaded");
        return Ok(c);
    }
    let c = keyring::load(Duration::from_secs(120)).await?;
    tracing::info!(source = "keyring", "42 credentials loaded");
    Ok(c)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    // `--check-credentials`: only report whether the credentials can be loaded.
    if std::env::args().any(|a| a == "--check-credentials") {
        let (uid, secret) = credentials().await?;
        println!("42 credentials found (UID {} chars, secret {} chars)", uid.len(), secret.len());
        return Ok(());
    }
    let cfg = Config::from_env(credentials().await?)?;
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
