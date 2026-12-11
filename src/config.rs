//! Configuration from environment variables.

use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use url::Url;

/// Default 42 OAuth scopes requested for the user's token.
pub const DEFAULT_FT_SCOPES: &str = "public projects profile";
/// The single scope this server issues for its own access tokens.
pub const MCP_SCOPE: &str = "intra";

pub struct Config {
    /// Public base URL of this server (no trailing slash), e.g. `https://host.example`.
    pub public_url: String,
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub ft_uid: String,
    pub ft_secret: String,
    /// Base URL of the 42 OAuth endpoints (`/oauth/authorize`, `/oauth/token`).
    pub ft_oauth_base: String,
    /// Base URL of the 42 API (`/v2/...`).
    pub ft_api_base: String,
    pub ft_scopes: String,
    /// When set, only these 42 logins may authorize.
    pub allowed_logins: Option<HashSet<String>>,
    pub access_ttl: u64,
    pub refresh_ttl: u64,
    /// Extra `Host` header values accepted on `/mcp` besides the public host.
    pub extra_allowed_hosts: Vec<String>,
    /// Redirect URIs authorization codes may be sent to.
    pub redirect_policy: crate::clients::RedirectPolicy,
}

/// Default redirect allowlist: the claude.ai / claude.com connector callbacks.
pub const DEFAULT_REDIRECT_URIS: &str =
    "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback";

impl std::fmt::Debug for Config {
    // Hand-written so the client secret never reaches logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("public_url", &self.public_url)
            .field("bind", &self.bind)
            .field("data_dir", &self.data_dir)
            .field("ft_uid", &"<set>")
            .field("ft_secret", &"<redacted>")
            .field("ft_oauth_base", &self.ft_oauth_base)
            .field("ft_api_base", &self.ft_api_base)
            .field("ft_scopes", &self.ft_scopes)
            .field("allowed_logins", &self.allowed_logins)
            .field("access_ttl", &self.access_ttl)
            .field("refresh_ttl", &self.refresh_ttl)
            .field("redirect_policy", &self.redirect_policy)
            .finish()
    }
}

fn env_opt(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn env_req(key: &str) -> Result<String> {
    env_opt(key).with_context(|| format!("environment variable {key} is required"))
}

fn env_u64(key: &str, default: u64) -> Result<u64> {
    match env_opt(key) {
        Some(v) => v.parse().with_context(|| format!("{key} must be an integer")),
        None => Ok(default),
    }
}

/// Normalise a public base URL: must be absolute http(s), no query/fragment, no trailing slash.
pub fn normalize_public_url(raw: &str) -> Result<String> {
    let url = Url::parse(raw).context("PUBLIC_URL is not a valid URL")?;
    match url.scheme() {
        "https" => {}
        "http" if matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) => {}
        _ => bail!("PUBLIC_URL must use https (http is allowed only for localhost)"),
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("PUBLIC_URL must not have a query or fragment");
    }
    // The well-known metadata paths are served from the root, so no base path.
    if url.path() != "/" {
        bail!("PUBLIC_URL must not have a path (serve the server at the root of its host)");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Read `ft_uid` and `ft_secret` files from a directory (trimmed, non-empty).
pub fn credentials_from_dir(dir: &std::path::Path) -> Result<Option<(String, String)>> {
    let read = |name: &str| -> Result<Option<String>> {
        let path = dir.join(name);
        if !path.exists() {
            return Ok(None);
        }
        let v = std::fs::read_to_string(&path).with_context(|| format!("read credential {name}"))?;
        let v = v.trim().to_string();
        if v.is_empty() {
            bail!("credential {name} is empty");
        }
        Ok(Some(v))
    };
    Ok(match (read("ft_uid")?, read("ft_secret")?) {
        (Some(u), Some(s)) => Some((u, s)),
        _ => None,
    })
}

/// Host name of a URL, without the port.
pub fn host_of(url: &str) -> String {
    Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default()
}

impl Config {
    /// `FT_UID` / `FT_SECRET` from the environment, when both are set.
    pub fn credentials_from_env() -> Option<(String, String)> {
        Some((env_opt("FT_UID")?, env_opt("FT_SECRET")?))
    }

    /// `ft_uid` / `ft_secret` from systemd's `$CREDENTIALS_DIRECTORY`, when both exist.
    pub fn credentials_from_systemd() -> Result<Option<(String, String)>> {
        let Some(dir) = env_opt("CREDENTIALS_DIRECTORY") else { return Ok(None) };
        credentials_from_dir(std::path::Path::new(&dir))
    }

    /// Everything except the 42 credentials comes from the environment; the caller
    /// resolves those (environment first, then the keyring).
    pub fn from_env(credentials: (String, String)) -> Result<Self> {
        let (ft_uid, ft_secret) = credentials;
        let public_url = normalize_public_url(&env_req("PUBLIC_URL")?)?;
        let allowed_logins = env_opt("FT_ALLOWED_LOGINS").map(|v| {
            v.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<HashSet<_>>()
        });
        Ok(Self {
            public_url,
            bind: env_opt("BIND")
                .unwrap_or_else(|| "127.0.0.1:8742".into())
                .parse()
                .context("BIND must be host:port")?,
            data_dir: env_opt("DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./data")),
            ft_uid,
            ft_secret,
            ft_oauth_base: env_opt("FT_OAUTH_BASE")
                .unwrap_or_else(|| "https://api.intra.42.fr".into())
                .trim_end_matches('/')
                .to_string(),
            ft_api_base: env_opt("FT_API_BASE")
                .unwrap_or_else(|| "https://api.intra.42.fr".into())
                .trim_end_matches('/')
                .to_string(),
            ft_scopes: env_opt("FT_SCOPES").unwrap_or_else(|| DEFAULT_FT_SCOPES.into()),
            allowed_logins,
            access_ttl: env_u64("ACCESS_TOKEN_TTL", 3600)?,
            refresh_ttl: env_u64("REFRESH_TOKEN_TTL", 30 * 24 * 3600)?,
            extra_allowed_hosts: env_opt("EXTRA_ALLOWED_HOSTS")
                .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default(),
            redirect_policy: crate::clients::RedirectPolicy {
                uris: env_opt("ALLOWED_REDIRECT_URIS")
                    .unwrap_or_else(|| DEFAULT_REDIRECT_URIS.into())
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                allow_loopback: match env_opt("ALLOW_LOOPBACK_REDIRECTS").as_deref() {
                    None | Some("true" | "1" | "yes") => true,
                    Some("false" | "0" | "no") => false,
                    Some(v) => bail!("ALLOW_LOOPBACK_REDIRECTS must be true or false, not {v:?}"),
                },
            },
        })
    }

    /// OAuth issuer identifier (RFC 8414) — the public base URL.
    pub fn issuer(&self) -> &str {
        &self.public_url
    }

    /// Canonical resource URI of the MCP endpoint (RFC 8707 / RFC 9728).
    pub fn resource(&self) -> String {
        format!("{}/mcp", self.public_url)
    }

    /// Redirect URI registered with the 42 application.
    pub fn ft_redirect_uri(&self) -> String {
        format!("{}/oauth/callback", self.public_url)
    }

    /// URL of the protected resource metadata document for `/mcp`.
    pub fn resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource/mcp", self.public_url)
    }

    /// Whether the public URL is https (decides the `Secure` cookie flag).
    pub fn is_https(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    /// Host name of the public URL, without the port: a reverse proxy (e.g. Tailscale
    /// Funnel on a non-default port) may forward a `Host` header with or without it.
    pub fn public_host(&self) -> String {
        host_of(&self.public_url)
    }

    pub fn login_allowed(&self, login: &str) -> bool {
        self.allowed_logins
            .as_ref()
            .is_none_or(|set| set.contains(&login.to_ascii_lowercase()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_dir() {
        let dir = std::env::temp_dir().join(format!("ft-intra-mcp-cred-{}", crate::util::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(credentials_from_dir(&dir).unwrap().is_none());
        std::fs::write(dir.join("ft_uid"), "u-abc\n").unwrap();
        assert!(credentials_from_dir(&dir).unwrap().is_none());
        std::fs::write(dir.join("ft_secret"), "s-def").unwrap();
        assert_eq!(credentials_from_dir(&dir).unwrap(), Some(("u-abc".into(), "s-def".into())));
        std::fs::write(dir.join("ft_secret"), "  ").unwrap();
        assert!(credentials_from_dir(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn public_url_normalisation() {
        assert_eq!(normalize_public_url("https://a.example/").unwrap(), "https://a.example");
        assert!(normalize_public_url("https://a.example/base/").is_err());
        assert_eq!(normalize_public_url("http://localhost:8742").unwrap(), "http://localhost:8742");
        assert!(normalize_public_url("http://a.example").is_err());
        assert!(normalize_public_url("https://a.example/?x=1").is_err());
    }

    #[test]
    fn public_host_has_no_port() {
        assert_eq!(host_of("https://h.example:10000"), "h.example");
        assert_eq!(host_of("https://h.example"), "h.example");
    }
}
