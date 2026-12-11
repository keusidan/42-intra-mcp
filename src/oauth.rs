//! The OAuth 2.1 authorization server in front of 42, and the bearer check for `/mcp`.
//!
//! Flow: MCP client → `/authorize` (consent page, browser cookie) → `/authorize/decision`
//! → 42 `/oauth/authorize` → `/oauth/callback` (code exchanged with 42 server-side)
//! → redirect to the MCP client with this server's own code → `/token`.
//! The MCP client only ever holds this server's tokens; 42 tokens stay on the server.

use crate::clients::{ClientResolver, resolve_redirect, valid_redirect_uri};
use crate::config::{Config, MCP_SCOPE};
use crate::ft::{FtClient, FtError, FtResponse};
use crate::store::{AuthCode, FtUser, IssuedTokens, Pending, Store};
use crate::util::{hash_token, html_escape, now, random_token, verify_pkce_s256};
use axum::body::Body;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use url::Url;

const FLOW_COOKIE: &str = "ftmcp_flow";

pub struct AppState {
    pub cfg: Arc<Config>,
    pub store: Arc<Store>,
    pub ft: Arc<FtClient>,
    pub clients: ClientResolver,
    refresh_lock: tokio::sync::Mutex<()>,
}

pub type Shared = Arc<AppState>;

/// Grant behind an authenticated `/mcp` request (inserted by [`require_bearer`]).
#[derive(Clone, Debug)]
pub struct GrantId(pub String);

impl AppState {
    pub fn new(cfg: Arc<Config>, store: Arc<Store>) -> anyhow::Result<Self> {
        let ft = Arc::new(FtClient::new(cfg.clone())?);
        Ok(Self { cfg, store, ft, clients: ClientResolver::default(), refresh_lock: tokio::sync::Mutex::new(()) })
    }

    /// A usable 42 access token for the grant, refreshing it when it is (nearly) expired
    /// or when `force` is set.
    async fn ft_token(&self, grant_id: &str, force: bool) -> Result<(String, FtUser), FtError> {
        let g = self.store.get_grant(grant_id).ok_or(FtError::Unauthorized)?;
        if !force && g.ft.expires_at > now() + 60 {
            return Ok((g.ft.access_token, g.user));
        }
        let _guard = self.refresh_lock.lock().await;
        // Another task may have refreshed while we waited.
        let g2 = self.store.get_grant(grant_id).ok_or(FtError::Unauthorized)?;
        if g2.ft.access_token != g.ft.access_token && g2.ft.expires_at > now() + 60 {
            return Ok((g2.ft.access_token, g2.user));
        }
        let Some(rt) = g2.ft.refresh_token.clone() else {
            let _ = self.store.revoke_grant(grant_id);
            return Err(FtError::Unauthorized);
        };
        match self.ft.refresh(&rt).await {
            Ok(mut t) => {
                if t.refresh_token.is_none() {
                    t.refresh_token = Some(rt);
                }
                let token = t.access_token.clone();
                if let Err(e) = self.store.update_ft_tokens(grant_id, t) {
                    tracing::error!(error = %e, "failed to persist refreshed 42 token");
                }
                Ok((token, g2.user))
            }
            Err(FtError::Unauthorized) => {
                let _ = self.store.revoke_grant(grant_id);
                Err(FtError::Unauthorized)
            }
            Err(e) => Err(e),
        }
    }

    /// The 42 user behind a grant (refreshing the 42 token if needed).
    pub async fn user(&self, grant_id: &str) -> Result<FtUser, FtError> {
        self.ft_token(grant_id, false).await.map(|(_, u)| u)
    }

    /// Call the 42 API on behalf of the grant's user. A 401 triggers one forced refresh.
    pub async fn call_ft(
        &self,
        grant_id: &str,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        form: Option<&[(String, String)]>,
    ) -> Result<FtResponse, FtError> {
        let (token, _) = self.ft_token(grant_id, false).await?;
        match self.ft.request(&token, method.clone(), path, query, form).await {
            Err(FtError::Unauthorized) => {
                let (token, _) = self.ft_token(grant_id, true).await?;
                let r = self.ft.request(&token, method, path, query, form).await;
                if matches!(r, Err(FtError::Unauthorized)) {
                    let _ = self.store.revoke_grant(grant_id);
                }
                r
            }
            r => r,
        }
    }
}

pub fn routes() -> Router<Shared> {
    // Metadata, registration and token endpoints may be called from browser-based
    // clients; they use no cookies, so any origin is fine.
    let cors = tower_http::cors::CorsLayer::new()
        .allow_origin(tower_http::cors::Any)
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]);
    let public = Router::new()
        .route("/.well-known/oauth-protected-resource", get(protected_resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource_metadata))
        .route("/.well-known/oauth-authorization-server", get(authorization_server_metadata))
        .route("/register", post(register))
        .route("/token", post(token))
        .layer(cors);
    Router::new()
        .merge(public)
        .route("/authorize", get(authorize))
        .route("/authorize/decision", post(decision))
        .route("/oauth/callback", get(callback))
}

// ---------- metadata ----------

async fn protected_resource_metadata(State(st): State<Shared>) -> Response {
    Json(json!({
        "resource": st.cfg.resource(),
        "authorization_servers": [st.cfg.issuer()],
        "scopes_supported": [MCP_SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "42 intra",
    }))
    .into_response()
}

async fn authorization_server_metadata(State(st): State<Shared>) -> Response {
    let iss = st.cfg.issuer();
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "registration_endpoint": format!("{iss}/register"),
        "scopes_supported": [MCP_SCOPE],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

// ---------- dynamic client registration (RFC 7591) ----------

fn registration_error(code: &str, desc: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": code, "error_description": desc}))).into_response()
}

async fn register(State(st): State<Shared>, body: Option<Json<Value>>) -> Response {
    let Some(Json(meta)) = body else {
        return registration_error("invalid_client_metadata", "body must be JSON");
    };
    let redirect_uris: Vec<String> = meta
        .get("redirect_uris")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if redirect_uris.is_empty() || redirect_uris.len() > 10 {
        return registration_error("invalid_redirect_uri", "redirect_uris must list 1 to 10 URIs");
    }
    if let Some(bad) = redirect_uris.iter().find(|u| !valid_redirect_uri(u)) {
        return registration_error(
            "invalid_redirect_uri",
            &format!("unsupported redirect URI (https, or http on localhost only): {bad}"),
        );
    }
    if let Some(bad) = redirect_uris.iter().find(|u| !st.cfg.redirect_policy.allows(u)) {
        tracing::warn!(redirect_uri = %bad, "registration refused: redirect URI not in ALLOWED_REDIRECT_URIS");
        return registration_error("invalid_redirect_uri", &format!("redirect URI is not allowed on this server: {bad}"));
    }
    if let Some(gt) = meta.get("grant_types").and_then(Value::as_array)
        && !gt.iter().any(|g| g.as_str() == Some("authorization_code"))
    {
        return registration_error("invalid_client_metadata", "grant_types must include authorization_code");
    }
    let client_name = meta
        .get("client_name")
        .and_then(Value::as_str)
        .map(|s| s.chars().take(100).collect::<String>());
    match st.store.register_client(client_name.clone(), redirect_uris.clone()) {
        Ok(c) => (
            StatusCode::CREATED,
            Json(json!({
                "client_id": c.client_id,
                "client_id_issued_at": c.created_at,
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            })),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "client registration refused");
            registration_error("invalid_client_metadata", "registration is not available right now")
        }
    }
}

// ---------- authorization endpoint ----------

fn page(status: StatusCode, title: &str, body_html: &str) -> Response {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{t}</title>\
<style>body{{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;line-height:1.5}}\
code{{word-break:break-all;background:#f3f3f3;padding:0 .2em}}button{{font-size:1rem;padding:.5rem 1.2rem;margin-right:.6rem}}</style>\
</head><body><h1>{t}</h1>{body_html}</body></html>",
        t = html_escape(title)
    );
    let mut resp = (status, html).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    resp
}

fn error_page(msg: &str) -> Response {
    page(StatusCode::BAD_REQUEST, "Authorization error", &format!("<p>{}</p>", html_escape(msg)))
}

fn redirect(location: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Redirect back to the MCP client with `params` (plus `state` and `iss`, RFC 9207).
fn client_redirect(cfg: &Config, redirect_uri: &str, state: Option<&str>, params: &[(&str, &str)]) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else { return error_page("invalid redirect_uri") };
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", cfg.issuer());
    }
    redirect(url.as_str())
}

fn client_error(cfg: &Config, redirect_uri: &str, state: Option<&str>, code: &str, desc: &str) -> Response {
    client_redirect(cfg, redirect_uri, state, &[("error", code), ("error_description", desc)])
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn flow_cookie(cfg: &Config, value: &str) -> HeaderValue {
    let secure = if cfg.is_https() { "; Secure" } else { "" };
    // Lax: sent on the top-level redirect back from 42, not on cross-site POSTs.
    HeaderValue::from_str(&format!("{FLOW_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600{secure}"))
        .expect("cookie is ASCII")
}

fn resource_ok(cfg: &Config, resource: &str) -> bool {
    let r = resource.trim_end_matches('/');
    r == cfg.resource() || r == cfg.issuer()
}

async fn authorize(State(st): State<Shared>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let cfg = &st.cfg;
    let Some(client_id) = q.get("client_id") else { return error_page("client_id is missing") };
    let client = match st.clients.resolve(&st.store, client_id).await {
        Ok(c) => c,
        Err(e) => return error_page(&format!("client could not be identified: {e}")),
    };
    let Some(redirect_uri) = resolve_redirect(&client, q.get("redirect_uri").map(String::as_str)) else {
        return error_page("redirect_uri is missing or not registered for this client");
    };
    // Applies to CIMD clients and to clients registered before the policy changed.
    if !cfg.redirect_policy.allows(&redirect_uri) {
        tracing::warn!(%redirect_uri, client_id = %client.client_id, "authorization refused: redirect URI not allowed");
        return error_page("this client's redirect URI is not allowed on this server");
    }
    // From here on, errors go back to the client.
    let state = q.get("state").map(String::as_str);
    if q.get("response_type").map(String::as_str) != Some("code") {
        return client_error(cfg, &redirect_uri, state, "unsupported_response_type", "only response_type=code");
    }
    let challenge = q.get("code_challenge").filter(|c| (43..=128).contains(&c.len()));
    if challenge.is_none() || q.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return client_error(cfg, &redirect_uri, state, "invalid_request", "PKCE with S256 is required");
    }
    if let Some(r) = q.get("resource")
        && !resource_ok(cfg, r)
    {
        return client_error(cfg, &redirect_uri, state, "invalid_target", "unknown resource");
    }
    let browser = cookie_value(&headers, FLOW_COOKIE)
        .filter(|v| v.len() == 43 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        .unwrap_or_else(random_token);
    let pending = Pending {
        client_id: client.client_id.clone(),
        client_name: client.client_name.clone(),
        redirect_uri: redirect_uri.clone(),
        code_challenge: challenge.unwrap().clone(),
        state: state.map(str::to_string),
        resource: cfg.resource(),
        scope: MCP_SCOPE.into(),
        browser_hash: hash_token(&browser),
        ft_state: None,
        created_at: now(),
    };
    let pending_id = match st.store.insert_pending(pending) {
        Ok(id) => id,
        Err(_) => return client_error(cfg, &redirect_uri, state, "temporarily_unavailable", "try again later"),
    };
    let name = client.client_name.as_deref().unwrap_or("(unnamed client)");
    let redirect_host = Url::parse(&redirect_uri).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let body = format!(
        "<p><strong>{name}</strong> wants to use your 42 intra account through this MCP server.</p>\
<p>It will be able to read your profile, projects, evaluations, slots, locations, events and exams, \
and to create or delete evaluation slots and (un)subscribe to events and exams for you.</p>\
<p>After you allow it, you will be sent to <strong>{host}</strong>.<br>Client ID: <code>{cid}</code><br>\
Redirect URI: <code>{ruri}</code></p>\
<p>Only allow this if you started this connection yourself.</p>\
<form method=\"post\" action=\"/authorize/decision\">\
<input type=\"hidden\" name=\"pending\" value=\"{pid}\">\
<button type=\"submit\" name=\"decision\" value=\"approve\">Allow</button>\
<button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
        name = html_escape(name),
        host = html_escape(&redirect_host),
        cid = html_escape(&client.client_id),
        ruri = html_escape(&redirect_uri),
        pid = html_escape(&pending_id),
    );
    let mut resp = page(StatusCode::OK, "Connect to 42 intra", &body);
    resp.headers_mut().insert(header::SET_COOKIE, flow_cookie(cfg, &browser));
    resp
}

async fn decision(State(st): State<Shared>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    let cfg = &st.cfg;
    let Some(pending_id) = f.get("pending") else { return error_page("missing request") };
    let Some(p) = st.store.get_pending(pending_id) else {
        return error_page("this authorization request expired; start again from your MCP client");
    };
    // CSRF: the form must be posted by the browser that was shown it.
    let same_browser = cookie_value(&headers, FLOW_COOKIE).is_some_and(|c| hash_token(&c) == p.browser_hash);
    if !same_browser {
        return error_page("this request was not started in this browser");
    }
    if f.get("decision").map(String::as_str) != Some("approve") {
        st.store.remove_pending(pending_id);
        return client_error(cfg, &p.redirect_uri, p.state.as_deref(), "access_denied", "the user denied access");
    }
    let ft_state = random_token();
    if !st.store.mark_consented(pending_id, ft_state.clone()) {
        return error_page("this authorization request was already used");
    }
    redirect(&st.ft.authorize_url(&ft_state))
}

async fn callback(State(st): State<Shared>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let cfg = &st.cfg;
    let Some(ft_state) = q.get("state") else { return error_page("state is missing") };
    let Some(p) = st.store.take_pending_by_ft_state(ft_state) else {
        return error_page("unknown or expired authorization request; start again from your MCP client");
    };
    let same_browser = cookie_value(&headers, FLOW_COOKIE).is_some_and(|c| hash_token(&c) == p.browser_hash);
    if !same_browser {
        return error_page("this request was not started in this browser");
    }
    let state = p.state.as_deref();
    if q.contains_key("error") {
        return client_error(cfg, &p.redirect_uri, state, "access_denied", "42 authorization was not granted");
    }
    let Some(code) = q.get("code") else {
        return client_error(cfg, &p.redirect_uri, state, "server_error", "42 returned no code");
    };
    let ft_tokens = match st.ft.exchange_code(code, ft_state).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "42 code exchange failed");
            return client_error(cfg, &p.redirect_uri, state, "server_error", "42 token exchange failed");
        }
    };
    let user = match st.ft.whoami(&ft_tokens.access_token).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "42 /v2/me failed");
            return client_error(cfg, &p.redirect_uri, state, "server_error", "could not read the 42 profile");
        }
    };
    if !cfg.login_allowed(&user.login) {
        tracing::warn!(login = %user.login, "login not in FT_ALLOWED_LOGINS");
        return client_error(cfg, &p.redirect_uri, state, "access_denied", "this 42 account is not allowed on this server");
    }
    tracing::info!(login = %user.login, client_id = %p.client_id, "authorization granted");
    let code = st.store.insert_code(AuthCode {
        client_id: p.client_id,
        redirect_uri: p.redirect_uri.clone(),
        code_challenge: p.code_challenge,
        resource: p.resource,
        scope: p.scope,
        user,
        ft: ft_tokens,
        created_at: now(),
    });
    client_redirect(cfg, &p.redirect_uri, state, &[("code", &code)])
}

// ---------- token endpoint ----------

fn token_error(status: StatusCode, code: &str, desc: &str) -> Response {
    let mut resp = (status, Json(json!({"error": code, "error_description": desc}))).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn token_ok(t: IssuedTokens) -> Response {
    let mut resp = Json(json!({
        "access_token": t.access_token,
        "token_type": "Bearer",
        "expires_in": t.expires_in,
        "refresh_token": t.refresh_token,
        "scope": t.scope,
    }))
    .into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

/// client_id from the form, or from HTTP Basic (a public client may still send it there).
fn token_client_id(headers: &HeaderMap, f: &HashMap<String, String>) -> Option<String> {
    use base64::Engine;
    if let Some(id) = f.get("client_id") {
        return Some(id.clone());
    }
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = auth.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let id = s.split(':').next()?;
    url::form_urlencoded::parse(format!("x={id}").as_bytes()).next().map(|(_, v)| v.into_owned())
}

async fn token(State(st): State<Shared>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    let cfg = &st.cfg;
    let Some(client_id) = token_client_id(&headers, &f) else {
        return token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client_id is required");
    };
    if let Some(r) = f.get("resource")
        && !resource_ok(cfg, r)
    {
        return token_error(StatusCode::BAD_REQUEST, "invalid_target", "unknown resource");
    }
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let (Some(code), Some(verifier)) = (f.get("code"), f.get("code_verifier")) else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_request", "code and code_verifier are required");
            };
            let Some(c) = st.store.take_code(code) else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "invalid or expired code");
            };
            if c.client_id != client_id {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "code was issued to another client");
            }
            if f.get("redirect_uri").is_some_and(|r| *r != c.redirect_uri) {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "redirect_uri mismatch");
            }
            if !verify_pkce_s256(verifier, &c.code_challenge) {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "PKCE verification failed");
            }
            match st.store.create_grant(c.client_id, c.resource, c.scope, c.user, c.ft, cfg.access_ttl, cfg.refresh_ttl) {
                Ok(t) => token_ok(t),
                Err(e) => {
                    tracing::error!(error = %e, "failed to store grant");
                    token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "could not store the grant")
                }
            }
        }
        Some("refresh_token") => {
            let Some(rt) = f.get("refresh_token") else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_request", "refresh_token is required");
            };
            match st.store.rotate(rt, &client_id, cfg.access_ttl, cfg.refresh_ttl) {
                Ok(Some(t)) => token_ok(t),
                Ok(None) => token_error(StatusCode::BAD_REQUEST, "invalid_grant", "invalid or expired refresh token"),
                Err(e) => {
                    tracing::error!(error = %e, "failed to rotate tokens");
                    token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "could not store the grant")
                }
            }
        }
        _ => token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "use authorization_code or refresh_token"),
    }
}

// ---------- bearer check for /mcp ----------

fn unauthorized(cfg: &Config, presented: bool) -> Response {
    let err = if presented { "error=\"invalid_token\", " } else { "" };
    let challenge = format!(
        "Bearer {err}resource_metadata=\"{}\", scope=\"{MCP_SCOPE}\"",
        cfg.resource_metadata_url()
    );
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": if presented { "invalid_token" } else { "unauthorized" }})),
    )
        .into_response();
    resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_str(&challenge).expect("ASCII"));
    resp
}

/// Middleware: accept only this server's own, unexpired access tokens issued for `/mcp`.
pub async fn require_bearer(State(st): State<Shared>, mut req: Request<Body>, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .map(str::to_string);
    let Some(token) = token else { return unauthorized(&st.cfg, false) };
    match st.store.grant_by_access(&token) {
        Some(g) if g.resource == st.cfg.resource() => {
            req.extensions_mut().insert(GrantId(g.grant_id));
            next.run(req).await
        }
        _ => unauthorized(&st.cfg, true),
    }
}
