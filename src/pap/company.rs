//! Discovering a Company for a Session: its `poppy.json`, the protocol
//! version to use, its identifier (OAuth issuer or `https://{domain}`), and
//! the URLs that may receive the Session header (spec 3, 3.2, 3.4, 5.2).

use serde_json::Value;
use url::Url;

use super::http::{Req, Resp, Transport};

pub const CLIENT_VERSION: &str = "1.0";
const MAX_REDIRECTS: usize = 3;

#[derive(Clone, Debug)]
pub struct Company {
    pub name: String,
    /// `organization.domain`, lower case, with a port when not 443.
    pub domain: String,
    pub version: String,
    pub doc: Value,
    /// Issuer if the Company has one, else `https://{domain}` (spec 3.2).
    pub identifier: String,
    pub issuer_metadata: Option<Value>,
    pub conversation: Option<Url>,
    pub tasks: Option<Url>,
    pub browser_session: Option<Url>,
    pub web_disabled: bool,
    pub auth_disabled: bool,
    /// Exact URLs and path prefixes that may receive the Session header.
    destinations: Vec<String>,
    prefixes: Vec<String>,
}

fn host_key(u: &Url) -> String {
    let h = u.host_str().unwrap_or("").to_ascii_lowercase();
    match u.port() {
        Some(p) if p != 443 => format!("{h}:{p}"),
        _ => h,
    }
}

fn https_url(v: Option<&Value>) -> Option<Url> {
    let u = Url::parse(v?.as_str()?).ok()?;
    (u.scheme() == "https" && u.query().is_none() && u.fragment().is_none()).then_some(u)
}

fn major(v: &str) -> Option<&str> {
    v.split('.').next()
}

/// Same major version (and, before 1.0, same minor) as ours (spec 3.4).
fn compatible(v: &str) -> bool {
    major(v) == major(CLIENT_VERSION) && major(v) != Some("0")
}

async fn get(t: &dyn Transport, url: &Url) -> Result<Resp, String> {
    t.send(Req::get(url.clone()).header("accept", "application/json")).await
}

/// GET the well-known document, following only HTTPS redirects that stay on
/// the exact well-known path (spec 3). Returns the document and its host.
async fn fetch_poppy(t: &dyn Transport, site: &str) -> Result<(Value, String), String> {
    let host = site.trim().trim_start_matches("https://").trim_end_matches('/');
    let mut url = Url::parse(&format!("https://{host}/.well-known/poppy.json")).map_err(|_| format!("'{site}' is not a site name"))?;
    for _ in 0..=MAX_REDIRECTS {
        let r = get(t, &url).await?;
        if (300..400).contains(&r.status) {
            let next = r.header("location").and_then(|l| url.join(l).ok()).ok_or("a redirect without a location")?;
            if next.scheme() != "https" || next.path() != "/.well-known/poppy.json" || next.query().is_some() {
                return Err("poppy.json redirected somewhere it may not go".into());
            }
            url = next;
            continue;
        }
        if r.status == 404 {
            return Err(format!("{host} does not publish a poppy.json"));
        }
        if r.status != 200 {
            return Err(format!("poppy.json answered HTTP {}", r.status));
        }
        let doc = r.json().ok_or("poppy.json is not JSON")?;
        return Ok((doc, host_key(&url)));
    }
    Err("too many redirects for poppy.json".into())
}

impl Company {
    pub async fn discover(t: &dyn Transport, site: &str) -> Result<Self, String> {
        let (mut doc, served) = fetch_poppy(t, site).await?;
        let domain = doc.pointer("/organization/domain").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if domain != served {
            return Err(format!("poppy.json names {domain} but was served by {served}"));
        }
        // Version (spec 3.4): ours, or one listed in supported_versions.
        let mut version = doc.get("protocol_version").and_then(Value::as_str).unwrap_or("").to_string();
        if !compatible(&version) {
            let alt = doc
                .get("supported_versions")
                .and_then(Value::as_object)
                .and_then(|m| m.iter().filter(|(k, _)| compatible(k)).max_by(|a, b| a.0.cmp(b.0)).map(|(k, v)| (k.clone(), v.clone())));
            let Some((v, u)) = alt else { return Err(format!("the Company speaks protocol {version}; tidegate speaks {CLIENT_VERSION}")) };
            let u = https_url(Some(&u)).ok_or("bad supported_versions URL")?;
            if host_key(&u) != served {
                return Err("supported_versions points to another host".into());
            }
            let r = get(t, &u).await?;
            if r.status != 200 {
                return Err(format!("the {v} document answered HTTP {}", r.status));
            }
            let d = r.json().ok_or("the versioned document is not JSON")?;
            if d.get("protocol_version").and_then(Value::as_str) != Some(v.as_str()) {
                return Err("the versioned document has another protocol_version".into());
            }
            doc = d;
            version = v;
        }
        let name = doc.pointer("/organization/name").and_then(Value::as_str).unwrap_or(&domain).to_string();
        let auth_disabled = doc.pointer("/auth/disabled").and_then(Value::as_bool).unwrap_or(false);
        let (identifier, issuer_metadata) = find_issuer(t, &doc, &domain).await?;

        let conversation = doc
            .pointer("/agent/protocols")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find(|p| p.get("type").and_then(Value::as_str) == Some("poppy")))
            .and_then(|p| https_url(p.get("endpoint")));
        let tasks = https_url(doc.pointer("/tasks/endpoint"));
        let browser_session = https_url(doc.pointer("/web/browser_session_endpoint"));
        let web_disabled = doc.pointer("/web/disabled").and_then(Value::as_bool).unwrap_or(false);

        let mut destinations = Vec::new();
        let mut prefixes = Vec::new();
        if let Some(c) = &conversation {
            destinations.push(c.to_string());
            prefixes.push(format!("{}/", c.as_str().trim_end_matches('/')));
        }
        if let Some(u) = &tasks {
            destinations.push(u.to_string());
        }
        if let Some(b) = &browser_session {
            destinations.push(format!("{}/authorize", b.as_str().trim_end_matches('/')));
        }
        for api in doc.get("apis").and_then(Value::as_array).into_iter().flatten() {
            if api.get("type").and_then(Value::as_str) == Some("mcp") {
                if let Some(u) = https_url(api.get("url")) {
                    destinations.push(u.to_string());
                }
            }
        }
        // Extension endpoints (for example Operations' `endpoint`).
        for entries in doc.get("extensions").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
            for e in entries.as_array().into_iter().flatten() {
                if let Some(u) = https_url(e.get("endpoint")) {
                    destinations.push(u.to_string());
                }
            }
        }
        Ok(Self { name, domain, version, doc, identifier, issuer_metadata, conversation, tasks, browser_session, web_disabled, auth_disabled, destinations, prefixes })
    }

    /// May this URL receive the Session header? Only URLs derived from
    /// poppy.json do; sharing a host is not enough (spec 5.2).
    pub fn is_destination(&self, url: &Url) -> bool {
        if url.scheme() != "https" || url.fragment().is_some() {
            return false;
        }
        let mut base = url.clone();
        base.set_query(None);
        let s = base.as_str();
        self.destinations.iter().any(|d| d == s) || self.prefixes.iter().any(|p| s.starts_with(p.as_str()))
    }

    /// A destination learned later (the feedback endpoint from the tasks
    /// response).
    pub fn add_destination(&mut self, url: &Url) {
        if url.scheme() == "https" && host_key(url) == self.domain {
            self.destinations.push(url.to_string());
        }
    }

    pub fn extension_names(&self) -> Vec<String> {
        self.doc.get("extensions").and_then(Value::as_object).map(|m| m.keys().cloned().collect()).unwrap_or_default()
    }

    pub fn issuer(&self) -> Option<&str> {
        self.issuer_metadata.as_ref().and_then(|m| m.get("issuer").and_then(Value::as_str))
    }

    pub fn grant_supported(&self, grant: &str) -> bool {
        self.issuer_metadata
            .as_ref()
            .and_then(|m| m.get("grant_types_supported"))
            .and_then(Value::as_array)
            .map(|a| a.iter().any(|g| g.as_str() == Some(grant)))
            .unwrap_or(false)
    }

    pub fn endpoint(&self, name: &str) -> Option<Url> {
        https_url(self.issuer_metadata.as_ref()?.get(name))
    }
}

/// RFC 8414 well-known URL for an issuer with or without a path.
fn issuer_metadata_url(issuer: &Url) -> Option<Url> {
    let path = issuer.path().trim_end_matches('/');
    Url::parse(&format!("https://{}/.well-known/oauth-authorization-server{}", host_key(issuer), path)).ok()
}

/// The Company identifier (spec 3.2). A failure to verify an issuer is an
/// error: it never falls back to the domain.
async fn find_issuer(t: &dyn Transport, doc: &Value, domain: &str) -> Result<(String, Option<Value>), String> {
    let resource = format!("https://{domain}");
    let prm_url = Url::parse(&format!("{resource}/.well-known/oauth-protected-resource")).map_err(|e| e.to_string())?;
    let named = doc.pointer("/auth/issuer").and_then(Value::as_str);
    let r = get(t, &prm_url).await?;
    let servers: Vec<String> = match r.status {
        404 => Vec::new(),
        200 => {
            let prm = r.json().ok_or("protected resource metadata is not JSON")?;
            if prm.get("resource").and_then(Value::as_str) != Some(resource.as_str()) {
                return Err("protected resource metadata names another resource".into());
            }
            match prm.get("authorization_servers") {
                None => Vec::new(),
                Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                Some(_) => return Err("authorization_servers is not a list".into()),
            }
        }
        s => return Err(format!("protected resource metadata answered HTTP {s}")),
    };
    if servers.is_empty() {
        if named.is_some() {
            return Err("poppy.json names an issuer the domain does not list".into());
        }
        return Ok((resource, None));
    }
    let issuer = match (named, servers.len()) {
        (Some(n), _) if servers.iter().any(|s| s == n) => n.to_string(),
        (Some(_), _) => return Err("poppy.json names an issuer the domain does not list".into()),
        (None, 1) => servers[0].clone(),
        (None, _) => return Err("the domain lists several issuers and poppy.json names none".into()),
    };
    let iu = Url::parse(&issuer).map_err(|_| "bad issuer URL")?;
    if iu.scheme() != "https" {
        return Err("the issuer is not HTTPS".into());
    }
    let mu = issuer_metadata_url(&iu).ok_or("bad issuer URL")?;
    let r = get(t, &mu).await?;
    if r.status != 200 {
        return Err(format!("issuer metadata answered HTTP {}", r.status));
    }
    let m = r.json().ok_or("issuer metadata is not JSON")?;
    if m.get("issuer").and_then(Value::as_str) != Some(issuer.as_str()) {
        return Err("issuer metadata names another issuer".into());
    }
    let lists = m.get("protected_resources").and_then(Value::as_array).map(|a| a.iter().any(|x| x.as_str() == Some(resource.as_str()))).unwrap_or(false);
    if !lists {
        return Err("the issuer does not list this domain as a protected resource".into());
    }
    Ok((issuer, Some(m)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_issuer_urls() {
        assert!(compatible("1.0") && compatible("1.1") && !compatible("0.4") && !compatible("2.0"));
        let u = issuer_metadata_url(&Url::parse("https://login.example.com/tenant1").unwrap()).unwrap();
        assert_eq!(u.as_str(), "https://login.example.com/.well-known/oauth-authorization-server/tenant1");
        let u = issuer_metadata_url(&Url::parse("https://shop.test").unwrap()).unwrap();
        assert_eq!(u.as_str(), "https://shop.test/.well-known/oauth-authorization-server");
    }
}
