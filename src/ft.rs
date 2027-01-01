//! Client for the 42 intra OAuth endpoints and API v2.
//!
//! One rate limiter is shared by every user, because the 42 limits
//! (2 requests/second, 1200 requests/hour) apply per application.

use crate::config::Config;
use crate::store::{FtTokens, FtUser};
use crate::util::now;
use serde::Deserialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio::sync::Mutex;

const PER_SECOND: usize = 2;
const PER_HOUR: usize = 1200;
const MAX_RETRIES: u32 = 3;

#[derive(Debug)]
pub enum FtError {
    /// The hourly budget is used up; retry after the given duration.
    RateLimited(Duration),
    /// The 42 token is invalid and could not be refreshed: the user must re-authorize.
    Unauthorized,
    /// A non-success HTTP status from 42.
    Status { status: u16, body: Value, www_authenticate: Option<String> },
    Network(String),
}

impl std::fmt::Display for FtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FtError::RateLimited(d) => write!(f, "42 API rate limit reached; retry in {}s", d.as_secs().max(1)),
            FtError::Unauthorized => write!(f, "the 42 authorization expired or was revoked; reconnect this MCP server"),
            FtError::Status { status, body, www_authenticate } => {
                write!(f, "42 API returned HTTP {status}: {body}")?;
                if let Some(w) = www_authenticate {
                    write!(f, " (WWW-Authenticate: {w})")?;
                }
                Ok(())
            }
            FtError::Network(e) => write!(f, "network error talking to 42: {e}"),
        }
    }
}

/// A successful API response.
#[derive(Debug)]
pub struct FtResponse {
    pub status: u16,
    pub body: Value,
    pub page: Option<u64>,
    pub per_page: Option<u64>,
    pub total: Option<u64>,
}

/// Sliding-window limiter for 2 req/s and 1200 req/h.
pub struct RateLimiter {
    sent: Mutex<VecDeque<Instant>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self { sent: Mutex::new(VecDeque::new()) }
    }
}

impl RateLimiter {
    /// Wait for a per-second slot; fail fast when the hourly budget is used up.
    pub async fn acquire(&self) -> Result<(), FtError> {
        loop {
            let wait = {
                let mut q = self.sent.lock().await;
                let t = Instant::now();
                while q.front().is_some_and(|f| t.duration_since(*f) >= Duration::from_secs(3600)) {
                    q.pop_front();
                }
                if q.len() >= PER_HOUR {
                    let oldest = *q.front().unwrap();
                    return Err(FtError::RateLimited(Duration::from_secs(3600) - t.duration_since(oldest)));
                }
                let recent = q.len().checked_sub(PER_SECOND).map(|i| q[i]);
                match recent {
                    Some(r) if t.duration_since(r) < Duration::from_secs(1) => {
                        Duration::from_secs(1) - t.duration_since(r)
                    }
                    _ => {
                        q.push_back(t);
                        return Ok(());
                    }
                }
            };
            tokio::time::sleep(wait).await;
        }
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    created_at: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

impl TokenResponse {
    fn into_tokens(self) -> FtTokens {
        // 42 returns `created_at` + `expires_in`; fall back to now + expires_in.
        let expires_in = self.expires_in.unwrap_or(7200);
        let base = self.created_at.filter(|c| c.abs_diff(now()) < 600).unwrap_or_else(now);
        FtTokens {
            access_token: self.access_token,
            refresh_token: self.refresh_token,
            expires_at: base + expires_in,
            scope: self.scope.unwrap_or_default(),
        }
    }
}

pub struct FtClient {
    cfg: Arc<Config>,
    http: reqwest::Client,
    limiter: RateLimiter,
}

impl FtClient {
    pub fn new(cfg: Arc<Config>) -> anyhow::Result<Self> {
        let tls = crate::tls::mlkem_client_config()?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .user_agent(concat!("ft-intra-mcp/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { cfg, http, limiter: RateLimiter::default() })
    }

    /// URL of the 42 consent page for this server's 42 application.
    pub fn authorize_url(&self, state: &str) -> String {
        let mut url = url::Url::parse(&format!("{}/oauth/authorize", self.cfg.ft_oauth_base)).expect("valid base");
        url.query_pairs_mut()
            .append_pair("client_id", &self.cfg.ft_uid)
            .append_pair("redirect_uri", &self.cfg.ft_redirect_uri())
            .append_pair("response_type", "code")
            .append_pair("scope", &self.cfg.ft_scopes)
            .append_pair("state", state);
        url.into()
    }

    async fn token_request(&self, form: &[(&str, &str)]) -> Result<FtTokens, FtError> {
        self.limiter.acquire().await?;
        let resp = self
            .http
            .post(format!("{}/oauth/token", self.cfg.ft_oauth_base))
            .form(form)
            .send()
            .await
            .map_err(|e| FtError::Network(e.without_url().to_string()))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp.json::<Value>().await.unwrap_or(Value::Null);
            // A rejected code or refresh token means the user has to log in again.
            if matches!(status, 400 | 401) {
                let err = body.get("error").cloned().unwrap_or_default();
                tracing::warn!(status, error = %err, "42 token request rejected");
                return Err(FtError::Unauthorized);
            }
            return Err(FtError::Status { status, body, www_authenticate: None });
        }
        let tr: TokenResponse = resp.json().await.map_err(|e| FtError::Network(e.without_url().to_string()))?;
        Ok(tr.into_tokens())
    }

    /// Exchange the code 42 sent to our callback (server side, with the client secret).
    pub async fn exchange_code(&self, code: &str, state: &str) -> Result<FtTokens, FtError> {
        let redirect = self.cfg.ft_redirect_uri();
        self.token_request(&[
            ("grant_type", "authorization_code"),
            ("client_id", &self.cfg.ft_uid),
            ("client_secret", &self.cfg.ft_secret),
            ("code", code),
            ("redirect_uri", &redirect),
            ("state", state),
        ])
        .await
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<FtTokens, FtError> {
        self.token_request(&[
            ("grant_type", "refresh_token"),
            ("client_id", &self.cfg.ft_uid),
            ("client_secret", &self.cfg.ft_secret),
            ("refresh_token", refresh_token),
        ])
        .await
    }

    /// Who owns this token: id, login and primary campus.
    pub async fn whoami(&self, access_token: &str) -> Result<FtUser, FtError> {
        let me = self.request(access_token, reqwest::Method::GET, "/v2/me", &[], None).await?.body;
        let id = me.get("id").and_then(Value::as_u64).ok_or_else(|| FtError::Status {
            status: 200,
            body: Value::String("/v2/me has no id".into()),
            www_authenticate: None,
        })?;
        let login = me.get("login").and_then(Value::as_str).unwrap_or_default().to_string();
        Ok(FtUser { id, login, campus_id: primary_campus(&me) })
    }

    /// Call the 42 API with a user token. `path` starts with `/v2/`.
    pub async fn request(
        &self,
        access_token: &str,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        form: Option<&[(String, String)]>,
    ) -> Result<FtResponse, FtError> {
        let idempotent = method == reqwest::Method::GET;
        let mut attempt = 0;
        loop {
            self.limiter.acquire().await?;
            let mut req = self
                .http
                .request(method.clone(), format!("{}{}", self.cfg.ft_api_base, path))
                .bearer_auth(access_token)
                .query(query);
            if let Some(form) = form {
                req = req.form(form);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) if idempotent && attempt < MAX_RETRIES => {
                    attempt += 1;
                    tracing::warn!(error = %e.without_url(), attempt, "retrying 42 request");
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                    continue;
                }
                Err(e) => return Err(FtError::Network(e.without_url().to_string())),
            };
            let status = resp.status().as_u16();
            let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
            let www_authenticate = header("www-authenticate");
            let retry_after = header("retry-after").and_then(|v| v.parse::<u64>().ok());
            let page = header("x-page").and_then(|v| v.parse().ok());
            let per_page = header("x-per-page").and_then(|v| v.parse().ok());
            let total = header("x-total").and_then(|v| v.parse().ok());

            // 429 and 5xx are retried for GET only (POST/DELETE might have happened).
            if (status == 429 || (status >= 500 && idempotent)) && attempt < MAX_RETRIES {
                attempt += 1;
                let wait = retry_after.unwrap_or(1u64 << attempt).min(30);
                tracing::warn!(status, attempt, wait, "retrying 42 request");
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }
            let bytes = resp.bytes().await.map_err(|e| FtError::Network(e.without_url().to_string()))?;
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes)
                    .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).chars().take(2000).collect()))
            };
            if status == 401 {
                return Err(FtError::Unauthorized);
            }
            if !(200..300).contains(&status) {
                return Err(FtError::Status { status, body, www_authenticate });
            }
            return Ok(FtResponse { status, body, page, per_page, total });
        }
    }
}

/// The campus marked primary in a `/v2/me` or `/v2/users/:id` body.
pub fn primary_campus(user: &Value) -> Option<u64> {
    let campus_users = user.get("campus_users")?.as_array()?;
    campus_users
        .iter()
        .find(|cu| cu.get("is_primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| campus_users.first())
        .and_then(|cu| cu.get("campus_id"))
        .and_then(Value::as_u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test(start_paused = true)]
    async fn limiter_spaces_requests_two_per_second() {
        let l = RateLimiter::default();
        let start = tokio::time::Instant::now();
        for _ in 0..6 {
            l.acquire().await.unwrap();
        }
        // 6 requests at 2/s: the 5th and 6th start no earlier than 2s.
        assert!(start.elapsed() >= Duration::from_secs(2));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn primary_campus_prefers_is_primary() {
        let me = json!({"campus_users": [
            {"campus_id": 1, "is_primary": false},
            {"campus_id": 26, "is_primary": true}
        ]});
        assert_eq!(primary_campus(&me), Some(26));
        assert_eq!(primary_campus(&json!({"campus_users": [{"campus_id": 9}]})), Some(9));
        assert_eq!(primary_campus(&json!({})), None);
    }
}
