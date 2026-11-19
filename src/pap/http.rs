//! The HTTP layer for the protocol: requests are plain values, sent through a
//! transport. Production uses a guarded client: HTTPS only, private and
//! loopback addresses refused at resolve time, no redirects followed (a
//! redirect must never carry a token or Session JWT), size and time caps.
//! Tests swap in a transport that talks to the spec's in-memory Company.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use url::Url;

use crate::guard::{self, Policy};

pub const MAX_BODY: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(40);

#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl Req {
    pub fn get(url: Url) -> Self {
        Self { method: "GET".into(), url, headers: vec![], body: None }
    }
    pub fn post_json(url: Url, body: &serde_json::Value) -> Self {
        Self { method: "POST".into(), url, headers: vec![("content-type".into(), "application/json".into())], body: Some(body.to_string().into_bytes()) }
    }
    pub fn post_form(url: Url, pairs: &[(&str, &str)]) -> Self {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish();
        Self { method: "POST".into(), url, headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())], body: Some(body.into_bytes()) }
    }
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_ascii_lowercase(), v.to_string()));
        self
    }
}

#[derive(Clone, Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
    /// The protocol error code of a JSON error body.
    pub fn error_code(&self) -> Option<String> {
        self.json().and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub type SendFuture = Pin<Box<dyn Future<Output = Result<Resp, String>> + Send>>;

pub trait Transport: Send + Sync {
    fn send(&self, req: Req) -> SendFuture;
}

/// The production transport.
pub struct Guarded {
    client: reqwest::Client,
    policy: Policy,
}

impl Guarded {
    pub fn transport(policy: Policy) -> Result<Arc<dyn Transport>, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(crate::fetch::GuardedResolver::new(policy)))
            .connect_timeout(Duration::from_secs(10))
            .timeout(TIMEOUT)
            .user_agent(crate::fetch::USER_AGENT)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(Self { client, policy }))
    }
}

impl Transport for Guarded {
    fn send(&self, req: Req) -> SendFuture {
        let client = self.client.clone();
        let policy = self.policy;
        Box::pin(async move {
            // Company URLs are HTTPS; plain HTTP only to private targets the
            // person allowed on purpose (local testing).
            if req.url.scheme() != "https" && !(req.url.scheme() == "http" && policy == Policy::AllowPrivate) {
                return Err(format!("refused: {} is not HTTPS", req.url.host_str().unwrap_or("")));
            }
            guard::check_url(&req.url, policy).map_err(|e| e.0)?;
            let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|e| e.to_string())?;
            let mut b = client.request(method, req.url.clone());
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            if let Some(body) = req.body {
                b = b.body(body);
            }
            let r = b.send().await.map_err(|e| format!("request failed: {e}"))?;
            let status = r.status().as_u16();
            let headers = r.headers().iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
            let mut body = Vec::new();
            let mut stream = r.bytes_stream();
            use futures_util::StreamExt;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| format!("reading the response failed: {e}"))?;
                if body.len() + chunk.len() > MAX_BODY {
                    return Err("the response is too large".into());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Resp { status, headers, body })
        })
    }
}

/// Header values that must never reach a log or the model.
pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let secret = matches!(k.to_ascii_lowercase().as_str(), "authorization" | "poppy-session" | "dpop" | "cookie" | "set-cookie");
            (k.clone(), if secret { "[hidden]".into() } else { v.clone() })
        })
        .collect()
}
