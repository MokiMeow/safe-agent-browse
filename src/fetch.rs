//! Plain HTTP fetch, the cheapest route: no browser, a few MB of memory.
//!
//! Every hostname is checked again after DNS resolution, and every redirect
//! target before it is followed, so a page cannot steer a request onto this
//! machine or its network. The client names itself in its user agent.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use futures_util::StreamExt;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    header::{HeaderMap, HeaderValue, ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE},
    redirect, Client,
};
use url::Url;

use crate::guard::{self, Policy, Refused};

pub const USER_AGENT: &str = concat!(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ",
    "Chrome/142.0.0.0 Safari/537.36 tidegate/",
    env!("CARGO_PKG_VERSION")
);
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDIRECTS: usize = 10;
/// The least time between two requests to the same host.
const MIN_GAP: Duration = Duration::from_millis(750);
const ACCEPT_WITH_MARKDOWN: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,text/markdown;q=0.9,*/*;q=0.8";
const ACCEPT_HTML: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

#[derive(Debug)]
pub enum FetchError {
    Refused(String),
    Timeout,
    TooLarge,
    Network(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::Refused(m) => write!(f, "refused: {m}"),
            FetchError::Timeout => f.write_str("timed out"),
            FetchError::TooLarge => write!(f, "response larger than {} MB", MAX_BODY_BYTES / 1024 / 1024),
            FetchError::Network(m) => write!(f, "network error: {m}"),
        }
    }
}

pub struct Fetched {
    pub status: u16,
    pub final_url: Url,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Retry-After on the response, when it had one.
    pub retry_after: Option<Duration>,
}

impl Fetched {
    /// Decode the body using the charset in Content-Type, else UTF-8.
    pub fn text(&self) -> String {
        let charset = self
            .content_type
            .as_deref()
            .and_then(|ct| ct.split(';').find_map(|p| p.trim().strip_prefix("charset=")))
            .map(|c| c.trim_matches('"').to_ascii_lowercase());
        match charset.as_deref() {
            Some("iso-8859-1") | Some("latin1") | Some("windows-1252") => self.body.iter().map(|&b| b as char).collect(),
            _ => String::from_utf8_lossy(&self.body).into_owned(),
        }
    }

    pub fn is_html(&self) -> bool {
        let ct = self.content_type.as_deref().unwrap_or("").to_ascii_lowercase();
        if ct.contains("html") {
            return true;
        }
        let head = String::from_utf8_lossy(&self.body[..self.body.len().min(512)]).to_ascii_lowercase();
        let head = head.trim_start();
        head.starts_with("<!doctype html") || head.starts_with("<html")
    }
}

/// Resolves names, then refuses any answer the policy does not allow.
pub(crate) struct GuardedResolver {
    policy: Policy,
}

impl GuardedResolver {
    pub(crate) fn new(policy: Policy) -> Self {
        Self { policy }
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            let mut allowed = Vec::new();
            let mut last_refusal = None;
            for a in addrs {
                match guard::check_ip(a.ip(), policy) {
                    Ok(()) => allowed.push(a),
                    Err(e) => last_refusal = Some(e),
                }
            }
            if allowed.is_empty() {
                let e = last_refusal.unwrap_or_else(|| Refused(format!("{host} did not resolve")));
                return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

pub struct Fetcher {
    client: Client,
    policy: Policy,
    /// When each host may next be asked: polite pacing.
    pacer: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    /// Web Bot Auth signer, when the person turned signing on.
    signer: Option<crate::botauth::Signer>,
}

impl Fetcher {
    pub fn new(policy: Policy) -> Result<Self, String> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
        let redirect_policy = redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error(Refused(format!("more than {MAX_REDIRECTS} redirects")));
            }
            match guard::check_url(attempt.url(), policy) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(e),
            }
        });
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .default_headers(headers)
            .redirect(redirect_policy)
            .dns_resolver(Arc::new(GuardedResolver { policy }))
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| format!("could not build the HTTP client: {e}"))?;
        Ok(Self { client, policy, pacer: Default::default(), signer: crate::botauth::Signer::from_env() })
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// GET a page. A 404 or 406 to a request that offered markdown is asked
    /// again for HTML only: some sites serve a markdown route that lacks pages
    /// the HTML site has.
    pub async fn get(&self, url: &Url, timeout: Duration) -> Result<Fetched, FetchError> {
        guard::check_url(url, self.policy).map_err(|e| FetchError::Refused(e.0))?;
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        self.pace(&host).await;
        let mut first = self.get_once(url, ACCEPT_WITH_MARKDOWN, timeout).await?;
        // A short Retry-After on 429/503 is honoured once; a long one is
        // remembered so the next request to the host waits it out.
        if matches!(first.status, 429 | 503) {
            if let Some(wait) = first.retry_after {
                if wait <= Duration::from_secs(10) {
                    tokio::time::sleep(wait).await;
                    self.pace(&host).await;
                    first = self.get_once(url, ACCEPT_WITH_MARKDOWN, timeout).await?;
                } else {
                    self.hold(&host, wait.min(Duration::from_secs(120)));
                }
            }
        }
        if matches!(first.status, 404 | 406) {
            if let Ok(second) = self.get_once(url, ACCEPT_HTML, timeout).await {
                if (200..300).contains(&second.status) {
                    return Ok(second);
                }
            }
        }
        Ok(first)
    }

    /// Wait until this host may be asked again, then book the next slot.
    async fn pace(&self, host: &str) {
        let wait = {
            let mut m = self.pacer.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            let next = m.get(host).copied().unwrap_or(now).max(now);
            m.insert(host.to_string(), next + MIN_GAP);
            if m.len() > 4096 {
                m.retain(|_, t| *t > now);
            }
            next - now
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    fn hold(&self, host: &str, d: Duration) {
        let mut m = self.pacer.lock().unwrap_or_else(|e| e.into_inner());
        m.insert(host.to_string(), std::time::Instant::now() + d);
    }

    async fn get_once(&self, url: &Url, accept: &'static str, timeout: Duration) -> Result<Fetched, FetchError> {
        let mut req = self.client.get(url.clone()).header(ACCEPT, accept).timeout(timeout);
        if let Some(s) = &self.signer {
            for (k, v) in s.headers(url) {
                req = req.header(k, v);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(classify)?;
        let status = resp.status().as_u16();
        let final_url = resp.url().clone();
        let content_type = resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_string);
        // Seconds form only; an HTTP date is treated as "a while".
        let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(|s| s.trim().parse::<u64>().map(Duration::from_secs).unwrap_or(Duration::from_secs(60)));
        if resp.content_length().map(|l| l as usize > MAX_BODY_BYTES).unwrap_or(false) {
            return Err(FetchError::TooLarge);
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(classify)?;
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Fetched { status, final_url, content_type, body, retry_after })
    }
}

fn classify(e: reqwest::Error) -> FetchError {
    if e.is_timeout() {
        return FetchError::Timeout;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&e);
    while let Some(err) = source {
        if let Some(r) = err.downcast_ref::<Refused>() {
            return FetchError::Refused(r.0.clone());
        }
        source = err.source();
    }
    let mut msg = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(err) = source {
        msg.push_str(": ");
        msg.push_str(&err.to_string());
        source = err.source();
    }
    FetchError::Network(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local_server(reply: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    static HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                    let (status, body, extra) = if reply == "md404" && req.contains("text/markdown") {
                        ("404 Not Found", "<h1>Not Found</h1>", "")
                    } else if reply == "busy-once" && HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        ("429 Too Many Requests", "slow down", "retry-after: 1\r\n")
                    } else {
                        ("200 OK", "<html><body><h1>Real page</h1></body></html>", "")
                    };
                    let out = format!("HTTP/1.1 {status}\r\ncontent-type: text/html\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(out.as_bytes()).await;
                });
            }
        });
        base
    }

    #[tokio::test]
    async fn private_targets_refused_by_default() {
        let base = local_server("ok").await;
        let f = Fetcher::new(Policy::PublicOnly).unwrap();
        let err = f.get(&Url::parse(&base).unwrap(), Duration::from_secs(5)).await.err().unwrap();
        assert!(matches!(err, FetchError::Refused(_)), "{err}");
        let f = Fetcher::new(Policy::AllowPrivate).unwrap();
        let ok = f.get(&Url::parse(&base).unwrap(), Duration::from_secs(5)).await.unwrap();
        assert_eq!(ok.status, 200);
    }

    #[tokio::test]
    async fn markdown_route_404_falls_back_to_html() {
        let base = local_server("md404").await;
        let f = Fetcher::new(Policy::AllowPrivate).unwrap();
        let got = f.get(&Url::parse(&base).unwrap(), Duration::from_secs(5)).await.unwrap();
        assert_eq!(got.status, 200);
        assert!(got.text().contains("Real page"));
    }

    #[tokio::test]
    async fn same_host_requests_are_spaced_and_short_retry_after_is_honoured() {
        let base = local_server("ok").await;
        let f = Fetcher::new(Policy::AllowPrivate).unwrap();
        let u = Url::parse(&base).unwrap();
        let t = std::time::Instant::now();
        f.get(&u, Duration::from_secs(5)).await.unwrap();
        f.get(&u, Duration::from_secs(5)).await.unwrap();
        assert!(t.elapsed() >= MIN_GAP, "{:?}", t.elapsed());

        let busy = local_server("busy-once").await;
        let f = Fetcher::new(Policy::AllowPrivate).unwrap();
        let got = f.get(&Url::parse(&busy).unwrap(), Duration::from_secs(5)).await.unwrap();
        assert_eq!(got.status, 200, "a 429 with Retry-After: 1 is retried once");
    }
}
