//! A Personal Agent Protocol (Poppy) 1.0 client: talk to a Company's own
//! agent and APIs as the person's agent, with a Session it signs itself,
//! Direct Sign-In in the person's own browser, and browser join for
//! tidegate's browser. See `personalagentprotocol.org`.
//!
//! The client needs a `client_id`: an HTTPS URL on a domain the person
//! controls, serving `agent.json` and `jwks.json` that `tidegate pap init`
//! writes. The signing key stays in the encrypted vault.

pub mod company;
pub mod conversation;
pub mod http;
pub mod join;
pub mod jose;
pub mod session;
pub mod signin;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::identity::vault::Vault;
use jose::EcKey;
use session::Client;

#[derive(Serialize, Deserialize, Clone)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub jwks_uri: String,
    /// The root ES256 private key (vault only).
    pub root_key: String,
    pub root_kid: String,
    /// The HTTPS callback page (`callback.html` next to agent.json).
    #[serde(default)]
    pub redirect_page: Option<String>,
    #[serde(default)]
    pub companies: BTreeMap<String, CompanyRecord>,
}

/// Per Company identifier: never derived from personal data (spec 5.1).
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct CompanyRecord {
    pub user_id: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub scopes: Option<String>,
}

/// Check a client_id: HTTPS, no query or fragment.
pub fn parse_client_id(s: &str) -> Result<Url, String> {
    let u = Url::parse(s).map_err(|_| "the client_id must be a full https:// URL".to_string())?;
    if u.scheme() != "https" || u.query().is_some() || u.fragment().is_some() || u.host_str().is_none() {
        return Err("the client_id must be an https:// URL without a query or fragment".into());
    }
    Ok(u)
}

/// Make the client: a new root key, saved in the vault. Replaces any
/// earlier client (its Companies' records go with it).
pub fn init(client_id: &str, name: &str) -> Result<ClientRecord, String> {
    let id = parse_client_id(client_id)?;
    let jwks_uri = id.join("jwks.json").map_err(|e| e.to_string())?;
    let root = EcKey::generate();
    let rec = ClientRecord {
        client_id: id.to_string(),
        client_name: if name.trim().is_empty() { "tidegate agent".into() } else { name.trim().into() },
        jwks_uri: jwks_uri.to_string(),
        root_key: root.secret_b64(),
        root_kid: root.thumbprint(),
        redirect_page: Some(id.join("callback.html").map_err(|e| e.to_string())?.to_string()),
        companies: BTreeMap::new(),
    };
    let mut v = Vault::open()?;
    v.data.pap = Some(rec.clone());
    v.save()?;
    Ok(rec)
}

/// The two public documents to host at the client_id and jwks_uri URLs.
pub fn documents(rec: &ClientRecord) -> Result<(Value, Value), String> {
    let root = EcKey::from_secret_b64(&rec.root_key)?;
    let mut jwk = root.public_jwk();
    jwk["kid"] = json!(rec.root_kid);
    jwk["alg"] = json!("ES256");
    jwk["use"] = json!("sig");
    let agent = json!({
        "client_id": rec.client_id,
        "client_name": rec.client_name,
        "jwks_uri": rec.jwks_uri,
        // RFC 8252 loopback redirect; the port is chosen at sign-in time.
        "redirect_uris": match &rec.redirect_page { Some(p) => json!([p]), None => json!(["http://127.0.0.1/callback"]) },
        "token_endpoint_auth_method": "private_key_jwt",
    });
    Ok((agent, json!({ "keys": [jwk] })))
}

pub fn load() -> Result<(Client, ClientRecord), String> {
    let v = Vault::open_existing()?.ok_or("no vault yet")?;
    let rec = v.data.pap.ok_or("the Personal Agent Protocol client is not set up: run `tidegate pap init --client-id https://your-domain/agent.json`")?;
    let root = EcKey::from_secret_b64(&rec.root_key)?;
    Ok((Client { client_id: rec.client_id.clone(), root, root_kid: rec.root_kid.clone(), redirect_page: rec.redirect_page.clone() }, rec))
}

/// The User ID for a Company identifier: random, stored, created once.
pub fn user_id(identifier: &str) -> Result<String, String> {
    let mut v = Vault::open()?;
    let rec = v.data.pap.as_mut().ok_or("not set up")?;
    if let Some(c) = rec.companies.get(identifier) {
        return Ok(c.user_id.clone());
    }
    let id = format!("u_{}", jose::random_id());
    rec.companies.insert(identifier.to_string(), CompanyRecord { user_id: id.clone(), ..Default::default() });
    v.save()?;
    Ok(id)
}

/// Store or clear the refresh token for a Company (keyed by full issuer).
pub fn set_refresh(identifier: &str, token: Option<String>, scopes: Option<String>) -> Result<(), String> {
    let mut v = Vault::open()?;
    let rec = v.data.pap.as_mut().ok_or("not set up")?;
    let c = rec.companies.entry(identifier.to_string()).or_default();
    c.refresh_token = token;
    c.scopes = scopes;
    v.save()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ids_are_checked() {
        assert!(parse_client_id("https://me.example/agent.json").is_ok());
        assert!(parse_client_id("http://me.example/agent.json").is_err());
        assert!(parse_client_id("https://me.example/agent.json?x=1").is_err());
        assert!(parse_client_id("agent.json").is_err());
    }
}
