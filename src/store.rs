//! State of the authorization server.
//!
//! Persistent (JSON file, mode 0600): dynamically registered clients and grants.
//! In memory only: pending authorization requests and one-time authorization codes,
//! both short-lived.
//!
//! Access and refresh tokens issued by this server are stored only as SHA-256 hashes.
//! The user's 42 tokens are stored as-is because the server must use them; protect
//! the data directory accordingly.

use crate::util::{hash_token, now, random_token};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Lifetime of a pending authorization request (consent + 42 login).
pub const PENDING_TTL: u64 = 15 * 60;
/// Lifetime of an authorization code issued to the MCP client.
pub const CODE_TTL: u64 = 5 * 60;
/// Caps that stop unauthenticated endpoints from growing state without bound.
pub const MAX_PENDING: usize = 1000;
pub const MAX_CLIENTS: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub created_at: u64,
}

/// The user's 42 OAuth tokens. Never returned to MCP clients.
#[derive(Clone, Serialize, Deserialize)]
pub struct FtTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix seconds.
    pub expires_at: u64,
    pub scope: String,
}

impl std::fmt::Debug for FtTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtTokens")
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Identity of the 42 user behind a grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FtUser {
    pub id: u64,
    pub login: String,
    pub campus_id: Option<u64>,
}

/// One user's authorization of one MCP client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub grant_id: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
    pub user: FtUser,
    pub ft: FtTokens,
    pub access_hash: String,
    pub access_expires_at: u64,
    pub refresh_hash: String,
    pub refresh_expires_at: u64,
    pub created_at: u64,
}

/// An authorization request waiting for consent and the 42 login.
#[derive(Debug, Clone)]
pub struct Pending {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: Option<String>,
    pub resource: String,
    pub scope: String,
    /// Hash of the browser-binding cookie set when the request was shown.
    pub browser_hash: String,
    /// Set once the user consents: the `state` sent to 42.
    pub ft_state: Option<String>,
    pub created_at: u64,
}

/// An authorization code waiting to be exchanged at the token endpoint.
#[derive(Debug, Clone)]
pub struct AuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub resource: String,
    pub scope: String,
    pub user: FtUser,
    pub ft: FtTokens,
    pub created_at: u64,
}

/// Tokens handed to the MCP client (plain values; only hashes are kept).
#[derive(Debug)]
pub struct IssuedTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub scope: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    clients: HashMap<String, Client>,
    #[serde(default)]
    grants: HashMap<String, Grant>,
}

pub struct Store {
    path: Option<PathBuf>,
    persisted: Mutex<Persisted>,
    pending: Mutex<HashMap<String, Pending>>,
    codes: Mutex<HashMap<String, AuthCode>>,
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).with_context(|| format!("open {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

impl Store {
    /// Open (or create) the store in `dir`. `None` keeps everything in memory (tests).
    pub fn open(dir: Option<&Path>) -> Result<Self> {
        let (path, persisted) = match dir {
            Some(dir) => {
                std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
                }
                let path = dir.join("store.json");
                let persisted = if path.exists() {
                    let raw = std::fs::read(&path)?;
                    serde_json::from_slice(&raw).context("store.json is corrupt")?
                } else {
                    Persisted::default()
                };
                (Some(path), persisted)
            }
            None => (None, Persisted::default()),
        };
        Ok(Self {
            path,
            persisted: Mutex::new(persisted),
            pending: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
        })
    }

    fn save(&self, p: &Persisted) -> Result<()> {
        if let Some(path) = &self.path {
            write_private(path, &serde_json::to_vec_pretty(p)?)?;
        }
        Ok(())
    }

    // ---- clients (dynamic registration) ----

    pub fn register_client(&self, client_name: Option<String>, redirect_uris: Vec<String>) -> Result<Client> {
        let mut p = self.persisted.lock().unwrap();
        if p.clients.len() >= MAX_CLIENTS {
            // Drop the oldest client that has no grant, to stay bounded.
            let in_use: std::collections::HashSet<_> = p.grants.values().map(|g| g.client_id.clone()).collect();
            let oldest = p
                .clients
                .values()
                .filter(|c| !in_use.contains(&c.client_id))
                .min_by_key(|c| c.created_at)
                .map(|c| c.client_id.clone());
            match oldest {
                Some(id) => {
                    p.clients.remove(&id);
                }
                None => anyhow::bail!("too many registered clients"),
            }
        }
        let client = Client {
            client_id: format!("dcr_{}", random_token()),
            client_name,
            redirect_uris,
            created_at: now(),
        };
        p.clients.insert(client.client_id.clone(), client.clone());
        self.save(&p)?;
        Ok(client)
    }

    pub fn get_client(&self, client_id: &str) -> Option<Client> {
        self.persisted.lock().unwrap().clients.get(client_id).cloned()
    }

    // ---- pending authorization requests ----

    pub fn insert_pending(&self, pending: Pending) -> Result<String> {
        let mut map = self.pending.lock().unwrap();
        let t = now();
        map.retain(|_, v| v.created_at + PENDING_TTL > t);
        if map.len() >= MAX_PENDING {
            anyhow::bail!("too many pending authorization requests");
        }
        let id = random_token();
        map.insert(id.clone(), pending);
        Ok(id)
    }

    pub fn get_pending(&self, id: &str) -> Option<Pending> {
        let map = self.pending.lock().unwrap();
        map.get(id).filter(|p| p.created_at + PENDING_TTL > now()).cloned()
    }

    /// Record consent by binding the request to a fresh 42 `state` (once only).
    pub fn mark_consented(&self, id: &str, ft_state: String) -> bool {
        let mut map = self.pending.lock().unwrap();
        match map.get_mut(id) {
            Some(p) if p.created_at + PENDING_TTL > now() && p.ft_state.is_none() => {
                p.ft_state = Some(ft_state);
                true
            }
            _ => false,
        }
    }

    pub fn remove_pending(&self, id: &str) -> Option<Pending> {
        self.pending.lock().unwrap().remove(id)
    }

    /// Take (single use) the consented pending request that sent `ft_state` to 42.
    pub fn take_pending_by_ft_state(&self, ft_state: &str) -> Option<Pending> {
        let mut map = self.pending.lock().unwrap();
        let key = map
            .iter()
            .find(|(_, p)| p.ft_state.as_deref() == Some(ft_state))
            .map(|(k, _)| k.clone())?;
        map.remove(&key).filter(|p| p.created_at + PENDING_TTL > now())
    }

    // ---- authorization codes ----

    pub fn insert_code(&self, code: AuthCode) -> String {
        let mut map = self.codes.lock().unwrap();
        let t = now();
        map.retain(|_, v| v.created_at + CODE_TTL > t);
        let raw = random_token();
        map.insert(hash_token(&raw), code);
        raw
    }

    /// Take (single use) an unexpired authorization code.
    pub fn take_code(&self, raw: &str) -> Option<AuthCode> {
        let mut map = self.codes.lock().unwrap();
        map.remove(&hash_token(raw)).filter(|c| c.created_at + CODE_TTL > now())
    }

    // ---- grants ----

    #[allow(clippy::too_many_arguments)]
    pub fn create_grant(
        &self,
        client_id: String,
        resource: String,
        scope: String,
        user: FtUser,
        ft: FtTokens,
        access_ttl: u64,
        refresh_ttl: u64,
    ) -> Result<IssuedTokens> {
        let access = random_token();
        let refresh = random_token();
        let t = now();
        let grant = Grant {
            grant_id: random_token(),
            client_id,
            resource,
            scope: scope.clone(),
            user,
            ft,
            access_hash: hash_token(&access),
            access_expires_at: t + access_ttl,
            refresh_hash: hash_token(&refresh),
            refresh_expires_at: t + refresh_ttl,
            created_at: t,
        };
        let mut p = self.persisted.lock().unwrap();
        p.grants.retain(|_, g| g.refresh_expires_at > t);
        p.grants.insert(grant.grant_id.clone(), grant);
        self.save(&p)?;
        Ok(IssuedTokens { access_token: access, refresh_token: refresh, expires_in: access_ttl, scope })
    }

    /// Rotate both tokens of the grant that owns `refresh` (refresh token grant).
    pub fn rotate(&self, refresh: &str, client_id: &str, access_ttl: u64, refresh_ttl: u64) -> Result<Option<IssuedTokens>> {
        let hash = hash_token(refresh);
        let t = now();
        let mut p = self.persisted.lock().unwrap();
        let Some(grant) = p.grants.values_mut().find(|g| g.refresh_hash == hash) else {
            return Ok(None);
        };
        if grant.client_id != client_id || grant.refresh_expires_at <= t {
            return Ok(None);
        }
        let access = random_token();
        let new_refresh = random_token();
        grant.access_hash = hash_token(&access);
        grant.access_expires_at = t + access_ttl;
        grant.refresh_hash = hash_token(&new_refresh);
        grant.refresh_expires_at = t + refresh_ttl;
        let scope = grant.scope.clone();
        self.save(&p)?;
        Ok(Some(IssuedTokens { access_token: access, refresh_token: new_refresh, expires_in: access_ttl, scope }))
    }

    /// The grant whose access token is `token`, if it is still valid.
    pub fn grant_by_access(&self, token: &str) -> Option<Grant> {
        let hash = hash_token(token);
        let t = now();
        let p = self.persisted.lock().unwrap();
        p.grants
            .values()
            .find(|g| crate::util::ct_eq(g.access_hash.as_bytes(), hash.as_bytes()))
            .filter(|g| g.access_expires_at > t)
            .cloned()
    }

    pub fn get_grant(&self, grant_id: &str) -> Option<Grant> {
        self.persisted.lock().unwrap().grants.get(grant_id).cloned()
    }

    pub fn update_ft_tokens(&self, grant_id: &str, ft: FtTokens) -> Result<()> {
        let mut p = self.persisted.lock().unwrap();
        if let Some(g) = p.grants.get_mut(grant_id) {
            g.ft = ft;
            self.save(&p)?;
        }
        Ok(())
    }

    pub fn revoke_grant(&self, grant_id: &str) -> Result<()> {
        let mut p = self.persisted.lock().unwrap();
        if p.grants.remove(grant_id).is_some() {
            self.save(&p)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> FtUser {
        FtUser { id: 1, login: "norminet".into(), campus_id: Some(26) }
    }
    fn ft() -> FtTokens {
        FtTokens { access_token: "a".into(), refresh_token: Some("r".into()), expires_at: now() + 7200, scope: "public".into() }
    }

    #[test]
    fn code_is_single_use() {
        let s = Store::open(None).unwrap();
        let raw = s.insert_code(AuthCode {
            client_id: "c".into(),
            redirect_uri: "https://x/cb".into(),
            code_challenge: "ch".into(),
            resource: "r".into(),
            scope: "intra".into(),
            user: user(),
            ft: ft(),
            created_at: now(),
        });
        assert!(s.take_code(&raw).is_some());
        assert!(s.take_code(&raw).is_none());
    }

    #[test]
    fn refresh_rotates_and_invalidates_old_tokens() {
        let s = Store::open(None).unwrap();
        let t1 = s.create_grant("c".into(), "r".into(), "intra".into(), user(), ft(), 3600, 7200).unwrap();
        assert!(s.grant_by_access(&t1.access_token).is_some());
        // Wrong client cannot use the refresh token.
        assert!(s.rotate(&t1.refresh_token, "other", 3600, 7200).unwrap().is_none());
        let t2 = s.rotate(&t1.refresh_token, "c", 3600, 7200).unwrap().unwrap();
        assert!(s.grant_by_access(&t1.access_token).is_none());
        assert!(s.grant_by_access(&t2.access_token).is_some());
        assert!(s.rotate(&t1.refresh_token, "c", 3600, 7200).unwrap().is_none());
    }

    #[test]
    fn persists_grants_and_clients() {
        let dir = std::env::temp_dir().join(format!("ft-intra-mcp-test-{}", random_token()));
        let token;
        let client_id;
        {
            let s = Store::open(Some(&dir)).unwrap();
            client_id = s.register_client(Some("t".into()), vec!["https://x/cb".into()]).unwrap().client_id;
            token = s.create_grant(client_id.clone(), "r".into(), "intra".into(), user(), ft(), 3600, 7200).unwrap();
        }
        let s = Store::open(Some(&dir)).unwrap();
        assert!(s.get_client(&client_id).is_some());
        assert!(s.grant_by_access(&token.access_token).is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("store.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_file(dir.join("store.json")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn consent_binds_once() {
        let s = Store::open(None).unwrap();
        let id = s
            .insert_pending(Pending {
                client_id: "c".into(),
                client_name: None,
                redirect_uri: "https://x/cb".into(),
                code_challenge: "ch".into(),
                state: None,
                resource: "r".into(),
                scope: "intra".into(),
                browser_hash: "b".into(),
                ft_state: None,
                created_at: now(),
            })
            .unwrap();
        assert!(s.mark_consented(&id, "fs".into()));
        assert!(!s.mark_consented(&id, "fs2".into()));
        assert!(s.take_pending_by_ft_state("fs").is_some());
        assert!(s.take_pending_by_ft_state("fs").is_none());
    }
}
