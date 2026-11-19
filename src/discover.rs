//! Finds the routes a company offers agents on purpose, before any scraping.
//!
//! Personal Agent Protocol (Poppy) companies publish
//! `/.well-known/poppy.json`, listing APIs, MCP servers, a company agent and
//! browser-join support. A company that publishes it would rather be used
//! through those than scraped. This module only discovers and validates;
//! using the routes is the protocol client's job.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::fetch::Fetcher;

const CACHE_FOR: Duration = Duration::from_secs(3600);
const MAX_DOC_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct Protocol {
    /// `protocol_version` from the document.
    pub version: String,
    pub organization: String,
    /// API kinds offered, such as "openapi" or "mcp", with their descriptions.
    pub apis: Vec<String>,
    /// Descriptions of the company agent's conversation endpoints.
    pub agents: Vec<String>,
    /// The company asks agents not to use a browser on its site.
    pub web_disabled: bool,
    /// The site supports joining a browser to a protocol session.
    pub browser_join: bool,
    /// Extension names, such as "ucp" or "browser-control".
    pub extensions: Vec<String>,
}

#[derive(Default)]
pub struct Discovery {
    cache: Mutex<HashMap<String, (Instant, Option<Protocol>)>>,
}

impl Discovery {
    pub fn new() -> Self {
        Self::default()
    }

    /// The protocol document for a URL's host, if the host publishes a valid
    /// one. Misses are cached too, so a site is asked at most once an hour.
    pub async fn poppy(&self, fetcher: &Fetcher, url: &Url) -> Option<Protocol> {
        let host = url.host_str()?.to_ascii_lowercase();
        if let Some((at, hit)) = self.cache.lock().ok()?.get(&host) {
            if at.elapsed() < CACHE_FOR {
                return hit.clone();
            }
        }
        let found = fetch_poppy(fetcher, &host).await;
        if let Ok(mut c) = self.cache.lock() {
            c.insert(host, (Instant::now(), found.clone()));
        }
        found
    }
}

async fn fetch_poppy(fetcher: &Fetcher, host: &str) -> Option<Protocol> {
    let doc_url = Url::parse(&format!("https://{host}/.well-known/poppy.json")).ok()?;
    let got = fetcher.get(&doc_url, Duration::from_secs(6)).await.ok()?;
    if got.status != 200 || got.body.len() > MAX_DOC_BYTES {
        return None;
    }
    // The spec allows redirects only to HTTPS, ending at the same path.
    if got.final_url.scheme() != "https" || got.final_url.path() != "/.well-known/poppy.json" {
        return None;
    }
    let doc: Value = serde_json::from_slice(&got.body).ok()?;
    parse(&doc, got.final_url.host_str()?)
}

/// Validate and summarise a poppy.json document served by `served_host`.
pub fn parse(doc: &Value, served_host: &str) -> Option<Protocol> {
    let version = doc.get("protocol_version")?.as_str()?.to_string();
    let org = doc.get("organization")?;
    // The document must name the host that served it.
    let domain = org.get("domain")?.as_str()?.to_ascii_lowercase();
    if domain != served_host.to_ascii_lowercase() {
        return None;
    }
    let name = org.get("name").and_then(Value::as_str).unwrap_or(&domain).to_string();
    let list = |v: Option<&Value>, f: &dyn Fn(&Value) -> Option<String>| -> Vec<String> {
        v.and_then(Value::as_array).map(|a| a.iter().filter_map(f).collect()).unwrap_or_default()
    };
    let apis = list(doc.get("apis"), &|a| {
        let kind = a.get("type")?.as_str()?;
        let desc = a.get("description").and_then(Value::as_str).unwrap_or("");
        Some(if desc.is_empty() { kind.to_string() } else { format!("{kind}: {desc}") })
    });
    let agents = list(doc.pointer("/agent/protocols"), &|p| {
        p.get("description").and_then(Value::as_str).map(str::to_string)
    });
    let web = doc.get("web");
    let web_disabled = web.and_then(|w| w.get("disabled")).and_then(Value::as_bool).unwrap_or(false);
    let browser_join = web.and_then(|w| w.get("browser_session_endpoint")).and_then(Value::as_str).is_some();
    let extensions = doc
        .get("extensions")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    Some(Protocol { version, organization: name, apis, agents, web_disabled, browser_join, extensions })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_and_checks_domain() {
        let doc = json!({
            "protocol_version": "1.0",
            "organization": { "name": "Shop", "domain": "shop.example" },
            "apis": [{ "type": "mcp", "url": "https://shop.example/mcp", "description": "Orders" }],
            "agent": { "protocols": [{ "type": "poppy", "endpoint": "https://shop.example/agent", "description": "Returns and exchanges" }] },
            "web": { "browser_session_endpoint": "https://shop.example/poppy/browser-session" },
            "extensions": { "ucp": [{ "version": "1" }] }
        });
        let p = parse(&doc, "shop.example").unwrap();
        assert_eq!(p.version, "1.0");
        assert_eq!(p.apis, vec!["mcp: Orders"]);
        assert_eq!(p.agents, vec!["Returns and exchanges"]);
        assert!(p.browser_join && !p.web_disabled);
        assert_eq!(p.extensions, vec!["ucp"]);
        // A document naming another domain is ignored.
        assert!(parse(&doc, "evil.example").is_none());
    }
}
