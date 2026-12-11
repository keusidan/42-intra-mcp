//! Loading the 42 application credentials from the desktop keyring
//! (gnome-keyring or any Freedesktop Secret Service provider, over D-Bus).
//!
//! Items are found by label, case-insensitively:
//! UID: `42-uid`, `42-apis-uid`, `42_uid`, `intra42_uid`;
//! secret: `42-apis-secret`, `42-secret`, `42_secret`, `intra42_secret`.

use anyhow::{Context, Result, bail};
use secret_service::{EncryptionType, SecretService};
use std::time::Duration;

const UID_LABELS: [&str; 4] = ["42-uid", "42-apis-uid", "42_uid", "intra42_uid"];
const SECRET_LABELS: [&str; 4] = ["42-apis-secret", "42-secret", "42_secret", "intra42_secret"];

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Uid,
    Secret,
}

/// Which credential a keyring item label names, if any.
pub fn classify(label: &str) -> Option<Kind> {
    let l = label.trim().to_ascii_lowercase();
    if UID_LABELS.contains(&l.as_str()) {
        Some(Kind::Uid)
    } else if SECRET_LABELS.contains(&l.as_str()) {
        Some(Kind::Secret)
    } else {
        None
    }
}

fn decode(bytes: Vec<u8>, what: &str) -> Result<String> {
    let s = String::from_utf8(bytes).with_context(|| format!("keyring {what} is not UTF-8"))?;
    let s = s.trim().to_string();
    if s.is_empty() {
        bail!("keyring {what} is empty");
    }
    Ok(s)
}

/// Read `(uid, secret)` from the keyring. A locked collection is unlocked first, which
/// shows the keyring's unlock prompt on the desktop; `unlock_timeout` bounds the wait.
pub async fn load(unlock_timeout: Duration) -> Result<(String, String)> {
    let ss = SecretService::connect(EncryptionType::Dh)
        .await
        .context("cannot reach the Secret Service (gnome-keyring) on the D-Bus session bus")?;
    let mut uid = None;
    let mut secret = None;
    for collection in ss.get_all_collections().await.context("cannot list keyring collections")? {
        if collection.is_locked().await.unwrap_or(true) {
            tracing::info!("keyring collection is locked; asking the desktop to unlock it");
            match tokio::time::timeout(unlock_timeout, collection.unlock()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "keyring collection stayed locked");
                    continue;
                }
                Err(_) => {
                    tracing::warn!("timed out waiting for the keyring unlock prompt");
                    continue;
                }
            }
        }
        for item in collection.get_all_items().await.context("cannot list keyring items")? {
            let Ok(label) = item.get_label().await else { continue };
            match classify(&label) {
                Some(Kind::Uid) if uid.is_none() => uid = Some(decode(item.get_secret().await?, "UID")?),
                Some(Kind::Secret) if secret.is_none() => {
                    secret = Some(decode(item.get_secret().await?, "secret")?)
                }
                _ => {}
            }
        }
        if uid.is_some() && secret.is_some() {
            break;
        }
    }
    match (uid, secret) {
        (Some(u), Some(s)) => Ok((u, s)),
        (u, s) => bail!(
            "42 credentials not found in the keyring (UID found: {}, secret found: {}); \
expected items labelled 42-uid and 42-apis-secret, or set FT_UID and FT_SECRET",
            u.is_some(),
            s.is_some()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(classify("42-uid"), Some(Kind::Uid));
        assert_eq!(classify(" INTRA42_UID "), Some(Kind::Uid));
        assert_eq!(classify("42-apis-secret"), Some(Kind::Secret));
        assert_eq!(classify("42_secret"), Some(Kind::Secret));
        assert_eq!(classify("github-token"), None);
        assert_eq!(classify(""), None);
    }
}
