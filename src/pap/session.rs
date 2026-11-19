//! A Session with one Company (spec 5): a random `sid`, the User ID for that
//! Company, a delegated key vouched for by the client's root key, and a new
//! Session JWT signed for every request. The Session header goes only to
//! destinations derived from poppy.json; tokens and JWTs never reach the
//! model.

use std::{sync::Arc, time::Duration};

use super::{
    company::{Company, CLIENT_VERSION},
    http::{Req, Resp, Transport},
    jose::{random_id, sign_delegation, sign_session, EcKey, SessionClaims},
};
use crate::identity::vault::now;

/// The agent's identity as an OAuth client (spec 4.1).
pub struct Client {
    pub client_id: String,
    pub root: EcKey,
    pub root_kid: String,
    /// An HTTPS redirect page on the client's domain that forwards the
    /// sign-in result to the local listener (some Companies take only
    /// HTTPS redirect URIs). None: a loopback redirect URI directly.
    pub redirect_page: Option<String>,
}

#[derive(Debug)]
pub enum PapError {
    /// The request is not a Session destination; nothing was sent.
    NotDestination(String),
    /// The Company refused the Session itself; a new Session will not help.
    InvalidSession(String),
    /// The Company does not take this protocol version.
    VersionUnsupported,
    Http(String),
}

impl std::fmt::Display for PapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PapError::NotDestination(u) => write!(f, "refused to send the Session to {u}: not a destination listed in poppy.json"),
            PapError::InvalidSession(d) => write!(f, "the Company refused the Session (invalid_session): {}", if d.is_empty() { "check the client is accepted and the clock is right" } else { d.as_str() }),
            PapError::VersionUnsupported => f.write_str("the Company no longer accepts this protocol version"),
            PapError::Http(e) => f.write_str(e),
        }
    }
}

pub struct Session {
    pub company: Company,
    pub sid: String,
    pub user_id: String,
    delegated: EcKey,
    delegation: String,
    delegation_exp: u64,
    pub extensions: Vec<String>,
}

const RETRY_AFTER_CAP: u64 = 60;

impl Session {
    pub fn new(company: Company, client: &Client, user_id: &str, extensions: Vec<String>) -> Self {
        let delegated = EcKey::generate();
        let (delegation, delegation_exp) = sign_delegation(&client.root, &client.root_kid, &client.client_id, &delegated);
        Self { company, sid: random_id(), user_id: user_id.to_string(), delegated, delegation, delegation_exp, extensions }
    }

    /// Start a new Session after `session_ended` (spec 5.5): new sid, same User.
    fn renew(&mut self, client: &Client) {
        *self = Session::new(self.company.clone(), client, &self.user_id, self.extensions.clone());
    }

    fn refresh_delegation(&mut self, client: &Client) {
        if self.delegation_exp <= now() + 300 {
            // A new delegated key with its own delegation; Companies must not
            // depend on the key staying the same (spec 5.2).
            self.delegated = EcKey::generate();
            let (d, exp) = sign_delegation(&client.root, &client.root_kid, &client.client_id, &self.delegated);
            self.delegation = d;
            self.delegation_exp = exp;
        }
    }

    fn signed(&self, client: &Client, mut req: Req, access_token: Option<&str>) -> Req {
        let jwt = sign_session(
            &self.delegated,
            &self.delegation,
            &SessionClaims { client_id: &client.client_id, aud: &self.company.identifier, sid: &self.sid, sub: &self.user_id, method: &req.method, url: &req.url, access_token },
        );
        req.headers.retain(|(k, _)| !matches!(k.as_str(), "poppy-session" | "poppy-version" | "poppy-extensions" | "authorization"));
        req.headers.push(("poppy-session".into(), jwt));
        req.headers.push(("poppy-version".into(), CLIENT_VERSION.into()));
        if !self.extensions.is_empty() {
            let list: Vec<String> = self.extensions.iter().map(|e| format!("\"{e}\"")).collect();
            req.headers.push(("poppy-extensions".into(), list.join(", ")));
        }
        if let Some(t) = access_token {
            req.headers.push(("authorization".into(), format!("Bearer {t}")));
        }
        req
    }

    /// Send one request with the Session header. Handles 429 (waits
    /// Retry-After once) and `session_ended` (new Session, resend once).
    pub async fn send(&mut self, t: &Arc<dyn Transport>, client: &Client, req: Req, access_token: Option<&str>) -> Result<Resp, PapError> {
        if !self.company.is_destination(&req.url) {
            return Err(PapError::NotDestination(req.url.host_str().unwrap_or("").to_string()));
        }
        let mut renewed = false;
        let mut waited = false;
        loop {
            self.refresh_delegation(client);
            let r = t.send(self.signed(client, req.clone(), access_token)).await.map_err(PapError::Http)?;
            if r.status == 429 && !waited {
                let secs = r.header("retry-after").and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(5).min(RETRY_AFTER_CAP);
                tokio::time::sleep(Duration::from_secs(secs)).await;
                waited = true;
                continue;
            }
            match (r.status, r.error_code().as_deref()) {
                (400, Some("invalid_session")) => {
                    let d = r.json().and_then(|v| v.get("error_description").and_then(|x| x.as_str()).map(|s| s.chars().take(300).collect())).unwrap_or_default();
                    return Err(PapError::InvalidSession(d));
                }
                (400, Some("version_unsupported")) => return Err(PapError::VersionUnsupported),
                (400, Some("session_ended")) if !renewed => {
                    self.renew(client);
                    renewed = true;
                    continue;
                }
                _ => return Ok(r),
            }
        }
    }
}
