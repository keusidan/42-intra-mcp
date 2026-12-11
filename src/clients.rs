//! MCP client identification: redirect URI rules, Dynamic Client Registration
//! (RFC 7591) and Client ID Metadata Documents (CIMD).

use crate::store::{Client, Store};
use crate::util::now;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;
use url::Url;

const CIMD_MAX_BYTES: usize = 64 * 1024;
const CIMD_CACHE_TTL: u64 = 10 * 60;
const MAX_REDIRECT_URIS: usize = 10;

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

/// A redirect URI a client may register: https, or http on a loopback host (RFC 8252 §7.3).
/// No fragment and no userinfo.
pub fn valid_redirect_uri(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw) else { return false };
    if u.fragment().is_some() || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    match u.scheme() {
        "https" => u.host_str().is_some(),
        "http" => u.host_str().is_some_and(is_loopback_host),
        _ => false,
    }
}

/// Which redirect URIs this server will send codes to, whatever clients register.
#[derive(Debug, Clone)]
pub struct RedirectPolicy {
    /// Exact URIs allowed (e.g. the claude.ai connector callback).
    pub uris: Vec<String>,
    /// Also allow `http://localhost|127.0.0.1|[::1]` (any port), for local clients.
    pub allow_loopback: bool,
}

impl RedirectPolicy {
    pub fn allows(&self, uri: &str) -> bool {
        if !valid_redirect_uri(uri) {
            return false;
        }
        if self.uris.iter().any(|u| u == uri) {
            return true;
        }
        self.allow_loopback
            && Url::parse(uri).is_ok_and(|u| u.scheme() == "http" && u.host_str().is_some_and(is_loopback_host))
    }
}

/// Does the requested redirect URI match a registered one?
/// Exact string match, except that loopback http URIs may differ in port (RFC 8252 §7.3).
pub fn redirect_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(a), Ok(b)) = (Url::parse(registered), Url::parse(requested)) else { return false };
    a.scheme() == "http"
        && b.scheme() == "http"
        && a.host_str().is_some_and(is_loopback_host)
        && a.host_str() == b.host_str()
        && a.path() == b.path()
        && a.query() == b.query()
        && b.fragment().is_none()
}

/// Pick the redirect URI for an authorization request.
pub fn resolve_redirect(client: &Client, requested: Option<&str>) -> Option<String> {
    match requested {
        Some(r) => client.redirect_uris.iter().any(|reg| redirect_matches(reg, r)).then(|| r.to_string()),
        None if client.redirect_uris.len() == 1 => Some(client.redirect_uris[0].clone()),
        None => None,
    }
}

/// Is this `client_id` a CIMD URL? (https, with a path, no fragment/userinfo/dot segments)
pub fn is_cimd_client_id(client_id: &str) -> bool {
    let Ok(u) = Url::parse(client_id) else { return false };
    u.scheme() == "https"
        && u.host_str().is_some()
        && u.path() != "/"
        && !u.path().is_empty()
        && u.fragment().is_none()
        && u.username().is_empty()
        && u.password().is_none()
        && !client_id.contains("/./")
        && !client_id.contains("/../")
}

/// Validate a fetched CIMD document against the URL it came from.
pub fn parse_cimd(client_id: &str, doc: &Value) -> Result<Client, String> {
    let obj = doc.as_object().ok_or("metadata document is not a JSON object")?;
    if obj.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err("client_id in the metadata document does not match its URL".into());
    }
    let client_name = obj
        .get("client_name")
        .and_then(Value::as_str)
        .ok_or("metadata document has no client_name")?
        .to_string();
    let redirect_uris: Vec<String> = obj
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or("metadata document has no redirect_uris")?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    if redirect_uris.is_empty() || redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err("redirect_uris must list 1 to 10 URIs".into());
    }
    if let Some(bad) = redirect_uris.iter().find(|u| !valid_redirect_uri(u)) {
        return Err(format!("unsupported redirect URI: {bad}"));
    }
    // Only public clients are supported: no secret, so no client authentication methods.
    if let Some(m) = obj.get("token_endpoint_auth_method").and_then(Value::as_str)
        && m != "none"
    {
        return Err(format!("token_endpoint_auth_method {m} is not supported (only none)"));
    }
    Ok(Client { client_id: client_id.to_string(), client_name: Some(client_name), redirect_uris, created_at: now() })
}

/// True for addresses a server must not fetch on behalf of strangers.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 // 100.64.0.0/10 (CGNAT, Tailscale)
                || v4.octets()[0] >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link local
        }
    }
}

/// Resolves client IDs: registered (DCR) clients from the store, CIMD URLs by fetching them.
pub struct ClientResolver {
    cache: Mutex<HashMap<String, (Client, u64)>>,
}

impl Default for ClientResolver {
    fn default() -> Self {
        Self { cache: Mutex::new(HashMap::new()) }
    }
}

impl ClientResolver {
    pub async fn resolve(&self, store: &Store, client_id: &str) -> Result<Client, String> {
        if is_cimd_client_id(client_id) {
            if let Some((c, at)) = self.cache.lock().unwrap().get(client_id)
                && at + CIMD_CACHE_TTL > now()
            {
                return Ok(c.clone());
            }
            let client = fetch_cimd(client_id).await?;
            let mut cache = self.cache.lock().unwrap();
            if cache.len() > 500 {
                cache.clear();
            }
            cache.insert(client_id.to_string(), (client.clone(), now()));
            Ok(client)
        } else {
            store.get_client(client_id).ok_or_else(|| "unknown client_id".to_string())
        }
    }
}

async fn fetch_cimd(client_id: &str) -> Result<Client, String> {
    let url = Url::parse(client_id).map_err(|e| e.to_string())?;
    let host = url.host_str().ok_or("client_id has no host")?.to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    // Resolve once, refuse internal addresses, and pin the connection to the checked
    // address so a second DNS answer cannot point the request elsewhere.
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("cannot resolve client_id host: {e}"))?
        .collect();
    let addr = *addrs.first().ok_or("client_id host has no address")?;
    if addrs.iter().any(|a| is_forbidden_ip(a.ip())) {
        return Err("client_id host resolves to a private address".into());
    }
    let http = reqwest::Client::builder()
        .user_agent(concat!("ft-intra-mcp/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, addr)
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = http
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("cannot fetch client metadata: {}", e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!("client metadata URL returned HTTP {}", resp.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.without_url().to_string())? {
        body.extend_from_slice(&chunk);
        if body.len() > CIMD_MAX_BYTES {
            return Err("client metadata document is too large".into());
        }
    }
    let doc: Value = serde_json::from_slice(&body).map_err(|_| "client metadata is not valid JSON".to_string())?;
    parse_cimd(client_id, &doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redirect_policy() {
        let p = RedirectPolicy { uris: vec!["https://claude.ai/api/mcp/auth_callback".into()], allow_loopback: true };
        assert!(p.allows("https://claude.ai/api/mcp/auth_callback"));
        assert!(p.allows("http://localhost:33418/callback"));
        assert!(p.allows("http://127.0.0.1/cb"));
        assert!(!p.allows("https://claude.ai/api/mcp/auth_callback/x"));
        assert!(!p.allows("https://evil.example/cb"));
        let strict = RedirectPolicy { allow_loopback: false, ..p };
        assert!(!strict.allows("http://localhost:33418/callback"));
        assert!(strict.allows("https://claude.ai/api/mcp/auth_callback"));
    }

    #[test]
    fn redirect_uri_rules() {
        assert!(valid_redirect_uri("https://claude.ai/api/mcp/auth_callback"));
        assert!(valid_redirect_uri("http://localhost:33418/callback"));
        assert!(valid_redirect_uri("http://127.0.0.1/cb"));
        assert!(!valid_redirect_uri("http://evil.example/cb"));
        assert!(!valid_redirect_uri("https://a.example/cb#frag"));
        assert!(!valid_redirect_uri("javascript:alert(1)"));
        assert!(!valid_redirect_uri("https://user:pw@a.example/cb"));
    }

    #[test]
    fn loopback_port_may_vary_but_nothing_else() {
        assert!(redirect_matches("http://localhost/callback", "http://localhost:5555/callback"));
        assert!(!redirect_matches("http://localhost/callback", "http://localhost:5555/other"));
        assert!(!redirect_matches("https://a.example/cb", "https://a.example:444/cb"));
        assert!(!redirect_matches("https://a.example/cb", "https://a.example/cb2"));
    }

    #[test]
    fn cimd_client_id_shape() {
        assert!(is_cimd_client_id("https://app.example/oauth/client.json"));
        assert!(!is_cimd_client_id("https://app.example/"));
        assert!(!is_cimd_client_id("http://app.example/client.json"));
        assert!(!is_cimd_client_id("dcr_abc"));
        assert!(!is_cimd_client_id("https://app.example/a.json#x"));
    }

    #[test]
    fn cimd_document_validation() {
        let id = "https://app.example/client.json";
        let good = json!({"client_id": id, "client_name": "App", "redirect_uris": ["https://app.example/cb"]});
        assert_eq!(parse_cimd(id, &good).unwrap().redirect_uris, vec!["https://app.example/cb"]);
        let wrong_id = json!({"client_id": "https://other/x.json", "client_name": "App", "redirect_uris": ["https://app.example/cb"]});
        assert!(parse_cimd(id, &wrong_id).is_err());
        let no_name = json!({"client_id": id, "redirect_uris": ["https://app.example/cb"]});
        assert!(parse_cimd(id, &no_name).is_err());
        let bad_uri = json!({"client_id": id, "client_name": "App", "redirect_uris": ["http://evil.example/cb"]});
        assert!(parse_cimd(id, &bad_uri).is_err());
        let secret = json!({"client_id": id, "client_name": "App", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "client_secret_basic"});
        assert!(parse_cimd(id, &secret).is_err());
    }

    #[test]
    fn forbidden_ips() {
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.100.1.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"] {
            assert!(is_forbidden_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "2606:4700::1111"] {
            assert!(!is_forbidden_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}
