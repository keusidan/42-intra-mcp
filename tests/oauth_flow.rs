//! End-to-end test of the OAuth flow and MCP tools against a fake 42 server.

use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use ft_intra_mcp::config::Config;
use ft_intra_mcp::store::Store;
use ft_intra_mcp::{build_app, new_state};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const FAKE_42_TOKEN: &str = "ft-access-1";

#[derive(Default)]
struct Seen {
    token_forms: Vec<HashMap<String, String>>,
    slot_forms: Vec<HashMap<String, String>>,
}

fn bearer_ok(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {FAKE_42_TOKEN}"))
}

async fn spawn(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://127.0.0.1:{}", addr.port())
}

async fn fake_42(seen: Arc<Mutex<Seen>>) -> String {
    let s1 = seen.clone();
    let s2 = seen.clone();
    let router = Router::new()
        .route(
            "/oauth/token",
            post(move |Form(f): Form<HashMap<String, String>>| {
                let seen = s1.clone();
                async move {
                    let ok = f.get("client_secret").map(String::as_str) == Some("test-secret")
                        && f.get("code").map(String::as_str) == Some("ft-code");
                    seen.lock().unwrap().token_forms.push(f);
                    if !ok {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_grant"})));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": FAKE_42_TOKEN, "token_type": "bearer", "expires_in": 7200,
                            "refresh_token": "ft-refresh-1", "scope": "public projects profile",
                            "created_at": ft_intra_mcp::util::now()
                        })),
                    )
                }
            }),
        )
        .route(
            "/v2/me",
            get(|h: HeaderMap| async move {
                if !bearer_ok(&h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": 42, "login": "norminet", "wallet": 7,
                        "campus_users": [{"campus_id": 26, "is_primary": true}],
                        "cursus_users": [{"cursus": {"name": "42cursus"}, "cursus_id": 21, "level": 4.2}],
                        "projects_users": []
                    })),
                )
            }),
        )
        .route(
            "/v2/me/slots",
            get(|h: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                assert!(bearer_ok(&h));
                assert_eq!(q.get("filter[future]").map(String::as_str), Some("true"));
                let mut headers = HeaderMap::new();
                headers.insert("x-page", "1".parse().unwrap());
                headers.insert("x-per-page", "30".parse().unwrap());
                headers.insert("x-total", "1".parse().unwrap());
                (headers, Json(json!([{"id": 9, "begin_at": "2026-12-12T01:00:00.000Z"}])))
            }),
        )
        .route(
            "/v2/slots",
            post(move |h: HeaderMap, Form(f): Form<HashMap<String, String>>| {
                let seen = s2.clone();
                async move {
                    assert!(bearer_ok(&h));
                    seen.lock().unwrap().slot_forms.push(f);
                    (StatusCode::CREATED, Json(json!([{"id": 100}])))
                }
            }),
        );
    spawn(router).await
}

fn config(public_url: String, ft_base: String, allowed: Option<&str>) -> Config {
    Config {
        public_url,
        bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: ".".into(),
        ft_uid: "test-uid".into(),
        ft_secret: "test-secret".into(),
        ft_oauth_base: ft_base.clone(),
        ft_api_base: ft_base,
        ft_scopes: "public projects profile".into(),
        allowed_logins: allowed.map(|a| a.split(',').map(str::to_string).collect()),
        access_ttl: 3600,
        refresh_ttl: 86400,
        extra_allowed_hosts: vec![],
        redirect_policy: ft_intra_mcp::clients::RedirectPolicy {
            uris: vec!["https://claude.ai/api/mcp/auth_callback".into()],
            allow_loopback: true,
        },
    }
}

/// Start the server on a port we know before building the config.
async fn start_server(ft_base: String, allowed: Option<&str>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let state = new_state(config(base.clone(), ft_base, allowed), Store::open(None).unwrap()).unwrap();
    let app = build_app(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

fn http() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap()
}

fn pkce() -> (String, String) {
    let verifier = ft_intra_mcp::util::random_token() + "xyz";
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn location(r: &reqwest::Response) -> url::Url {
    url::Url::parse(r.headers().get("location").unwrap().to_str().unwrap()).unwrap()
}

fn param(u: &url::Url, k: &str) -> Option<String> {
    u.query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.into_owned())
}

const REDIRECT: &str = "http://localhost:9999/callback";

/// Run register → authorize → consent → callback; return (client_id, redirect after callback, verifier).
async fn authorize_flow(base: &str) -> (String, url::Url, String) {
    let c = http();
    let reg: Value = c
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "Test Client", "redirect_uris": [REDIRECT]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    let (verifier, challenge) = pkce();

    let resp = c
        .get(format!("{base}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", "client-state"),
            ("resource", &format!("{base}/mcp")),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
    let html = resp.text().await.unwrap();
    assert!(html.contains("Test Client"));
    let pending = html.split("name=\"pending\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();

    // CSRF: a post from another browser (no cookie) is refused.
    let csrf = c
        .post(format!("{base}/authorize/decision"))
        .form(&[("pending", pending.as_str()), ("decision", "approve")])
        .send()
        .await
        .unwrap();
    assert_eq!(csrf.status(), 400);

    let resp = c
        .post(format!("{base}/authorize/decision"))
        .header("cookie", &cookie)
        .form(&[("pending", pending.as_str()), ("decision", "approve")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let to_42 = location(&resp);
    assert_eq!(to_42.path(), "/oauth/authorize");
    assert_eq!(param(&to_42, "client_id").as_deref(), Some("test-uid"));
    assert_eq!(param(&to_42, "redirect_uri"), Some(format!("{base}/oauth/callback")));
    let ft_state = param(&to_42, "state").unwrap();

    // The callback from 42 must come back to the same browser.
    let foreign = c
        .get(format!("{base}/oauth/callback"))
        .query(&[("code", "ft-code"), ("state", ft_state.as_str())])
        .header("cookie", "ftmcp_flow=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), 400);
    (client_id, to_42, verifier)
}

#[tokio::test]
async fn full_oauth_flow_and_tools() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let ft = fake_42(seen.clone()).await;
    let base = start_server(ft, None).await;
    let c = http();

    // Unauthenticated /mcp → 401 pointing at the resource metadata.
    let r = c.post(format!("{base}/mcp")).json(&json!({})).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let www = r.headers().get("www-authenticate").unwrap().to_str().unwrap().to_string();
    assert!(www.contains(&format!("resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\"")), "{www}");

    let prm: Value = c.get(format!("{base}/.well-known/oauth-protected-resource/mcp")).send().await.unwrap().json().await.unwrap();
    assert_eq!(prm["resource"], format!("{base}/mcp"));
    assert_eq!(prm["authorization_servers"][0], base);
    let asm: Value = c.get(format!("{base}/.well-known/oauth-authorization-server")).send().await.unwrap().json().await.unwrap();
    assert_eq!(asm["issuer"], base);
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(asm["client_id_metadata_document_supported"], true);

    // The first flow is spent by the foreign-browser check (pending requests are single use).
    let _ = authorize_flow(&base).await;
    let (client_id, _back, verifier) = authorize_flow_with_callback(&base).await;

    let resp = c
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", verifier.split('|').nth(1).unwrap()),
            ("code_verifier", verifier.split('|').next().unwrap()),
            ("redirect_uri", "http://localhost:12345/callback"),
            ("resource", &format!("{base}/mcp")),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    let tok: Value = resp.json().await.unwrap();
    let access = tok["access_token"].as_str().unwrap().to_string();
    let refresh = tok["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(access, FAKE_42_TOKEN, "42 token must never reach the MCP client");

    // Code replay fails.
    let replay = c
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", verifier.split('|').nth(1).unwrap()),
            ("code_verifier", verifier.split('|').next().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 400);

    // 42 code exchange was done server side with the secret and our callback.
    {
        let s = seen.lock().unwrap();
        let f = s.token_forms.iter().find(|f| f.get("code").map(String::as_str) == Some("ft-code")).unwrap();
        assert_eq!(f["grant_type"], "authorization_code");
        assert_eq!(f["redirect_uri"], format!("{base}/oauth/callback"));
    }

    // MCP calls.
    let rpc = |body: Value, token: String| {
        let c = c.clone();
        let base = base.clone();
        async move {
            c.post(format!("{base}/mcp"))
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2025-06-18")
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    let init = rpc(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        access.clone(),
    )
    .await;
    assert_eq!(init.status(), 200, "{}", init.text().await.unwrap());

    let list: Value = rpc(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}), access.clone()).await.json().await.unwrap();
    let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 20, "{names:?}");
    for n in ["get_me", "create_slot", "delete_slot", "subscribe_event", "unregister_exam"] {
        assert!(names.contains(&n), "{n} missing");
    }

    let call = |name: &str, args: Value| json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": args}});
    let me: Value = rpc(call("get_me", json!({})), access.clone()).await.json().await.unwrap();
    let text = me["result"]["content"][0]["text"].as_str().unwrap();
    let me_body: Value = serde_json::from_str(text).unwrap();
    assert_eq!(me_body["login"], "norminet");
    assert_eq!(me_body["cursus"][0]["level"], 4.2);

    let slots: Value = rpc(call("list_my_slots", json!({})), access.clone()).await.json().await.unwrap();
    let slots_body: Value = serde_json::from_str(slots["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(slots_body["pagination"]["total"], 1);
    assert_eq!(slots_body["items"][0]["id"], 9);

    let created: Value = rpc(
        call("create_slot", json!({"begin_at": "2026-12-12T10:00:00+09:00", "end_at": "2026-12-12T11:00:00+09:00"})),
        access.clone(),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_ne!(created["result"]["isError"], true, "{created}");
    {
        let s = seen.lock().unwrap();
        let f = &s.slot_forms[0];
        assert_eq!(f["slot[user_id]"], "42");
        assert_eq!(f["slot[begin_at]"], "2026-12-12T10:00:00+09:00");
    }

    let bad: Value = rpc(call("get_user", json!({"user": "../me"})), access.clone()).await.json().await.unwrap();
    assert_eq!(bad["result"]["isError"], true);

    // Refresh rotates tokens; the old access token stops working.
    let r2: Value = c
        .post(format!("{base}/token"))
        .form(&[("grant_type", "refresh_token"), ("client_id", client_id.as_str()), ("refresh_token", refresh.as_str())])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access2 = r2["access_token"].as_str().unwrap().to_string();
    assert_eq!(rpc(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}), access).await.status(), 401);
    assert_eq!(rpc(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}), access2).await.status(), 200);
}

/// Like `authorize_flow` but completes the callback; returns "verifier|code" in the last slot.
async fn authorize_flow_with_callback(base: &str) -> (String, url::Url, String) {
    let c = http();
    let reg: Value = c
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "Test Client", "redirect_uris": [REDIRECT]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    let (verifier, challenge) = pkce();
    let resp = c
        .get(format!("{base}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", "http://localhost:12345/callback"), // loopback: any port
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", "client-state"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
    let html = resp.text().await.unwrap();
    let pending = html.split("name=\"pending\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let resp = c
        .post(format!("{base}/authorize/decision"))
        .header("cookie", &cookie)
        .form(&[("pending", pending.as_str()), ("decision", "approve")])
        .send()
        .await
        .unwrap();
    let to_42 = location(&resp);
    let ft_state = param(&to_42, "state").unwrap();
    let resp = c
        .get(format!("{base}/oauth/callback"))
        .query(&[("code", "ft-code"), ("state", ft_state.as_str())])
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let back = location(&resp);
    assert_eq!(back.as_str().split('?').next().unwrap(), "http://localhost:12345/callback");
    assert_eq!(param(&back, "state").as_deref(), Some("client-state"));
    assert_eq!(param(&back, "iss").as_deref(), Some(base));
    let code = param(&back, "code").unwrap();
    (client_id, back, format!("{verifier}|{code}"))
}

#[tokio::test]
async fn pkce_and_policy_errors() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let ft = fake_42(seen).await;
    let base = start_server(ft, Some("someone-else")).await;
    let c = http();

    // Unregistered redirect URI: error page, no redirect.
    let reg: Value = c
        .post(format!("{base}/register"))
        .json(&json!({"redirect_uris": [REDIRECT]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap();
    let r = c
        .get(format!("{base}/authorize"))
        .query(&[("response_type", "code"), ("client_id", client_id), ("redirect_uri", "https://evil.example/cb")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Missing PKCE: error redirected to the client.
    let r = c
        .get(format!("{base}/authorize"))
        .query(&[("response_type", "code"), ("client_id", client_id), ("redirect_uri", REDIRECT), ("state", "s")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    let l = location(&r);
    assert_eq!(param(&l, "error").as_deref(), Some("invalid_request"));
    assert_eq!(param(&l, "state").as_deref(), Some("s"));

    // Bad registrations: invalid URI, and a valid https URI outside the allowlist.
    let r = c.post(format!("{base}/register")).json(&json!({"redirect_uris": ["http://evil.example/cb"]})).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let r = c.post(format!("{base}/register")).json(&json!({"redirect_uris": ["https://evil.example/cb"]})).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"], "invalid_redirect_uri");
    let r = c
        .post(format!("{base}/register"))
        .json(&json!({"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);

    // Login not in the allowlist → access_denied at the callback.
    let (verifier, challenge) = pkce();
    let _ = verifier;
    let resp = c
        .get(format!("{base}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap();
    let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
    let html = resp.text().await.unwrap();
    let pending = html.split("name=\"pending\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let resp = c
        .post(format!("{base}/authorize/decision"))
        .header("cookie", &cookie)
        .form(&[("pending", pending.as_str()), ("decision", "approve")])
        .send()
        .await
        .unwrap();
    let ft_state = param(&location(&resp), "state").unwrap();
    let resp = c
        .get(format!("{base}/oauth/callback"))
        .query(&[("code", "ft-code"), ("state", ft_state.as_str())])
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(param(&location(&resp), "error").as_deref(), Some("access_denied"));

    // Unknown grant type.
    let r = c.post(format!("{base}/token")).form(&[("grant_type", "password"), ("client_id", client_id)]).send().await.unwrap();
    assert_eq!(r.status(), 400);
}
