//! The read ladder: the safest route that works, with every step recorded.
//!
//! 1. Discover what the company offers agents (poppy.json), in parallel.
//! 2. Plain fetch. Cheapest; most pages end here.
//! 3. A real browser (Firecrawl Local), when the fetch was blocked, empty or
//!    failed; with stealth allowed, it may climb to its stealth browser.
//! 4. Otherwise report what happened and what would unlock it.

use std::time::{Duration, Instant};

use serde::Serialize;
use url::Url;

use crate::{
    discover::{Discovery, Protocol},
    engines::{firecrawl, Engines},
    fetch::{FetchError, Fetcher},
    guard,
    markdown,
    outcome::{classify, Attempt, Status},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Fetch, then a browser, then (if allowed) stealth.
    Auto,
    /// Plain fetch only.
    Fetch,
    /// Straight to a browser.
    Browser,
}

pub struct ReadRequest {
    pub url: String,
    pub mode: Mode,
    pub main_only: bool,
    pub stealth_allowed: bool,
    pub timeout: Duration,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReadResult {
    pub url: String,
    pub final_url: Option<String>,
    pub title: Option<String>,
    pub status: Status,
    pub reason: String,
    /// The route that produced the content ("fetch", "browser", "stealth-browser").
    pub route: Option<String>,
    pub attempts: Vec<Attempt>,
    /// What the company offers agents, if it publishes poppy.json.
    pub protocol: Option<Protocol>,
    /// What could unlock a page that did not come back as real content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    #[serde(skip)]
    pub markdown: String,
    pub hidden_removed: usize,
}

pub struct Router {
    pub fetcher: Fetcher,
    pub discovery: Discovery,
    pub engines: Engines,
}

impl Router {
    pub fn new(policy: guard::Policy, engines: Engines) -> Result<Self, String> {
        Ok(Self { fetcher: Fetcher::new(policy)?, discovery: Discovery::new(), engines })
    }

    pub async fn read(&self, req: &ReadRequest) -> ReadResult {
        let mut result = ReadResult {
            url: req.url.clone(),
            final_url: None,
            title: None,
            status: Status::Failed,
            reason: String::new(),
            route: None,
            attempts: Vec::new(),
            protocol: None,
            next_step: None,
            markdown: String::new(),
            hidden_removed: 0,
        };
        let url = match parse_url(&req.url) {
            Ok(u) => u,
            Err(e) => {
                result.reason = e;
                return result;
            }
        };
        if let Err(e) = guard::check_url(&url, self.fetcher.policy()) {
            result.status = Status::Refused;
            result.reason = e.0;
            return result;
        }

        let discovery = self.discovery.poppy(&self.fetcher, &url);
        let first = async {
            if req.mode == Mode::Browser {
                None
            } else {
                Some(self.try_fetch(&url, req).await)
            }
        };
        let (protocol, fetched) = tokio::join!(discovery, first);
        result.protocol = protocol;

        if let Some((attempt, page)) = fetched {
            let done = attempt.status == Status::Ok;
            result.attempts.push(attempt);
            if let Some(page) = page {
                result.apply(page);
            }
            if done || req.mode == Mode::Fetch || !result.status.worth_escalating() {
                result.finish();
                return result;
            }
        }

        // A company that asks agents not to browse gets no browser.
        if result.protocol.as_ref().map(|p| p.web_disabled).unwrap_or(false) {
            result.reason = "the site asks agents not to use a browser (poppy.json web.disabled); use its APIs or agent".into();
            result.finish();
            return result;
        }

        match &self.engines.firecrawl {
            Some(bin) => {
                // A bot wall goes straight to stealth: a headless try rarely
                // passes one and only burns time, memory and the IP's standing.
                // A JavaScript shell or redirect stub needs only a browser.
                let walled = !result.attempts.is_empty()
                    && matches!(result.status, Status::Challenged | Status::Blocked | Status::Failed);
                let mut kinds = Vec::new();
                if !(walled && req.stealth_allowed) {
                    kinds.push(firecrawl::Kind::Headless);
                }
                if req.stealth_allowed {
                    kinds.push(firecrawl::Kind::Stealth);
                }
                for kind in kinds {
                    let done = self.render(bin, &url, kind, req, &mut result).await;
                    if done {
                        break;
                    }
                }
            }
            None => result.attempts.push(Attempt {
                route: "browser".into(),
                status: Status::Failed,
                reason: "no browser engine installed (run `tidegate doctor`)".into(),
                ms: 0,
            }),
        }
        if !req.stealth_allowed && result.status.worth_escalating() {
            result.next_step = Some("stealth is off; a stealth browser or a hand-off to the person may get this page".into());
        }
        result.finish();
        result
    }

    /// One browser rung. Returns true when it produced real content, or when
    /// the page cannot be had (refused, not found) and climbing is pointless.
    async fn render(&self, bin: &std::path::Path, url: &Url, kind: firecrawl::Kind, req: &ReadRequest, result: &mut ReadResult) -> bool {
        let started = Instant::now();
        let rendered = firecrawl::render(
            bin,
            self.engines.browser.as_deref(),
            url.as_str(),
            kind,
            self.fetcher.policy() == guard::Policy::AllowPrivate,
            req.timeout,
        )
        .await;
        let ms = started.elapsed().as_millis() as u64;
        let route = match kind {
            firecrawl::Kind::Headless => "browser",
            firecrawl::Kind::Stealth => "stealth-browser",
        };
        match rendered {
            Ok(r) => {
                let page = markdown::to_markdown(&r.html, req.main_only);
                let (mut status, mut reason) = classify(r.status, &page.markdown);
                if status == Status::Ok && is_thin(&r.html, &page.markdown) {
                    status = Status::Empty;
                    reason = "very little text for a large page; the content may be behind a dialog or still loading".into();
                }
                if status == Status::Ok && too_little(&page.markdown) {
                    status = Status::Empty;
                    reason = format!("only {} characters of text: likely an error or block page", crate::outcome::visible_chars(&page.markdown));
                }
                result.attempts.push(Attempt { route: route.into(), status, reason: reason.clone(), ms });
                // Keep the browser's page when it beats what came before.
                if status == Status::Ok || result.markdown.is_empty() {
                    result.apply(Page { status, reason, route, final_url: r.final_url, page });
                }
                status == Status::Ok || !status.worth_escalating()
            }
            Err(e) => {
                result.attempts.push(Attempt { route: route.into(), status: Status::Failed, reason: e, ms });
                false
            }
        }
    }

    async fn try_fetch(&self, url: &Url, req: &ReadRequest) -> (Attempt, Option<Page>) {
        let started = Instant::now();
        // The first rung gives up sooner when a browser can take over: some
        // edges silently drop non-browser connections instead of refusing.
        let timeout = if req.mode == Mode::Auto && self.engines.firecrawl.is_some() {
            req.timeout.min(Duration::from_secs(10))
        } else {
            req.timeout
        };
        let got = self.fetch_following_refresh(url, timeout).await;
        let ms = started.elapsed().as_millis() as u64;
        match got {
            Ok(f) => {
                let text = f.text();
                let page = if f.is_html() {
                    markdown::to_markdown(&text, req.main_only)
                } else {
                    markdown::Page { title: None, markdown: text.trim().to_string(), hidden_removed: 0 }
                };
                let (mut status, mut reason) = classify(Some(f.status), &page.markdown);
                // A page whose text is tiny next to its HTML is a JavaScript
                // shell that only a browser can fill in.
                if status == Status::Ok && f.is_html() && is_js_shell(&text, &page.markdown) {
                    status = Status::Empty;
                    reason = "the page builds its content with JavaScript".into();
                }
                if status == Status::Ok && too_little(&page.markdown) {
                    status = Status::Empty;
                    reason = format!("only {} characters of text: likely an error or block page", crate::outcome::visible_chars(&page.markdown));
                }
                // "Redirecting to ..." stubs send the visitor on with script.
                if status == Status::Ok && is_redirect_stub(&page.markdown) {
                    status = Status::Empty;
                    reason = "the page only redirects elsewhere".into();
                }
                let attempt = Attempt { route: "fetch".into(), status, reason: reason.clone(), ms };
                (
                    attempt,
                    Some(Page { status, reason, route: "fetch", final_url: Some(f.final_url.to_string()), page }),
                )
            }
            Err(e) => {
                let reason = e.to_string();
                // A refused target is final; nothing else may try it.
                if matches!(e, FetchError::Refused(_)) {
                    let attempt = Attempt { route: "fetch".into(), status: Status::Refused, reason: reason.clone(), ms };
                    return (attempt, Some(Page::refused(reason)));
                }
                (Attempt { route: "fetch".into(), status: Status::Failed, reason, ms }, None)
            }
        }
    }
}

impl Router {
    /// Fetch, following up to three instant `<meta http-equiv="refresh">`
    /// redirects the way a browser would.
    async fn fetch_following_refresh(&self, url: &Url, timeout: Duration) -> Result<crate::fetch::Fetched, FetchError> {
        let mut target = url.clone();
        for _ in 0..3 {
            let f = self.fetcher.get(&target, timeout).await?;
            if !f.is_html() || f.body.len() > 100_000 {
                return Ok(f);
            }
            match meta_refresh_target(&f.text(), &f.final_url) {
                Some(next) if next != target => target = next,
                _ => return Ok(f),
            }
        }
        self.fetcher.get(&target, timeout).await
    }
}

/// The target of an instant (5 s or less) meta refresh.
pub fn meta_refresh_target(html: &str, base: &Url) -> Option<Url> {
    let lower = html.to_ascii_lowercase();
    let at = lower.find("http-equiv=\"refresh\"").or_else(|| lower.find("http-equiv='refresh'")).or_else(|| lower.find("http-equiv=refresh"))?;
    let start = lower[..at].rfind("<meta")?;
    let end = at + lower[at..].find('>')?;
    let tag = &html[start..end];
    let tag_lower = &lower[start..end];
    let content = &tag[tag_lower.find("content=")? + 8..];
    let content = content.trim_start_matches(['"', '\'']);
    let delay: f64 = content.split([';', ',']).next()?.trim().parse().ok()?;
    if delay > 5.0 {
        return None;
    }
    let cl = content.to_ascii_lowercase();
    let u = &content[cl.find("url=")? + 4..];
    let u = u.trim_start_matches(['"', '\'']).split(['"', '\'', '>']).next()?.trim();
    if u.is_empty() {
        return None;
    }
    base.join(u).ok()
}

/// Under 100 visible characters is not a page worth stopping at: block
/// pages and error stubs are that short. (example.com, about 180, is not.)
pub fn too_little(markdown: &str) -> bool {
    crate::outcome::visible_chars(markdown) < 100
}

/// A rendered page of 100 KB or more that yields under 300 visible
/// characters: not real content, whatever the status says.
pub fn is_thin(html: &str, markdown: &str) -> bool {
    html.len() >= 100_000 && crate::outcome::visible_chars(markdown) < 300
}

/// A short page whose text says it is sending the visitor elsewhere.
pub fn is_redirect_stub(markdown: &str) -> bool {
    if crate::outcome::visible_chars(markdown) > 300 {
        return false;
    }
    let l = markdown.to_lowercase();
    ["redirecting", "you are being redirected", "if you are not redirected", "click here to continue", "please wait while"]
        .iter()
        .any(|p| l.contains(p))
}

struct Page {
    status: Status,
    reason: String,
    route: &'static str,
    final_url: Option<String>,
    page: markdown::Page,
}

impl Page {
    fn refused(reason: String) -> Self {
        Page {
            status: Status::Refused,
            reason,
            route: "fetch",
            final_url: None,
            page: markdown::Page { title: None, markdown: String::new(), hidden_removed: 0 },
        }
    }
}

impl ReadResult {
    fn apply(&mut self, p: Page) {
        self.status = p.status;
        self.reason = p.reason;
        self.route = Some(p.route.to_string());
        if p.final_url.is_some() {
            self.final_url = p.final_url;
        }
        self.title = p.page.title;
        self.markdown = p.page.markdown;
        self.hidden_removed = p.page.hidden_removed;
    }

    fn finish(&mut self) {
        if self.reason.is_empty() {
            if let Some(a) = self.attempts.last() {
                self.reason = a.reason.clone();
                self.status = a.status;
            }
        }
        if self.status != Status::Ok {
            self.route = self.attempts.last().map(|a| a.route.clone());
        }
    }
}

/// True when visible text is a tiny share of a sizeable HTML page that has
/// scripts: the content is waiting in JavaScript.
pub fn is_js_shell(html: &str, markdown: &str) -> bool {
    let visible = crate::outcome::visible_chars(markdown);
    if visible >= 1500 {
        return false;
    }
    let lower = html.to_ascii_lowercase();
    if !lower.contains("<script") {
        return false;
    }
    let mount = ["id=\"root\"", "id=\"app\"", "id=\"__next\"", "id=\"__nuxt\"", "ng-version", "<app-root"]
        .iter()
        .any(|m| lower.contains(m));
    (mount && visible < 400) || visible < 60 || (html.len() > 20_000 && (visible as f64) < html.len() as f64 * 0.01)
}

pub fn parse_url(input: &str) -> Result<Url, String> {
    let s = input.trim();
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    Url::parse(&with_scheme).map_err(|e| format!("'{input}' is not a URL: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_pages_are_not_content_but_small_real_pages_are() {
        let example = "# Example Domain\n\nThis domain is for use in documentation examples without needing permission. Avoid use in operations.\n\n[Learn more](https://iana.org/domains/example)";
        assert!(!too_little(example));
        assert_eq!(crate::outcome::classify(Some(200), example).0, crate::outcome::Status::Ok);
        let ebay = "SORRY\n\nSomething went wrong on our end\n\n---\n\n0.291cc517.1795103718.6641e6e2\n\n---\n\nPlease go back and try again.";
        assert_eq!(crate::outcome::classify(Some(200), ebay).0, crate::outcome::Status::Challenged);
        let imdb = "Let's confirm you are human\n\nComplete the security check before continuing. This step verifies that you are not a bot.";
        assert_eq!(crate::outcome::classify(Some(200), imdb).0, crate::outcome::Status::Challenged);
        assert!(too_little("SORRY"));
    }

    #[test]
    fn js_shells() {
        let shell = format!("<html><body><div id=\"root\"></div><script src=a.js></script>{}</body></html>", " ".repeat(100));
        assert!(is_js_shell(&shell, "Loading"));
        let article = "word ".repeat(500);
        assert!(!is_js_shell("<html><script></script><p>..</p></html>", &article));
        assert!(!is_js_shell("<html><p>Short static page</p></html>", "Short static page here"));
    }

    #[test]
    fn redirects() {
        let base = Url::parse("https://www.airbnb.com/s/Paris/homes").unwrap();
        let html = r#"<html><head><meta http-equiv="refresh" content="0; url=https://www.airbnb.co.in/s/Paris/homes"></head></html>"#;
        assert_eq!(meta_refresh_target(html, &base).unwrap().as_str(), "https://www.airbnb.co.in/s/Paris/homes");
        assert!(meta_refresh_target(r#"<meta http-equiv="refresh" content="60; url=/x">"#, &base).is_none());
        assert!(is_redirect_stub("Redirecting to www.airbnb.co.in"));
        assert!(!is_redirect_stub(&format!("{} redirecting", "word ".repeat(200))));
    }

    #[test]
    fn urls() {
        assert_eq!(parse_url("example.com").unwrap().as_str(), "https://example.com/");
        assert!(parse_url("http://[bad").is_err());
    }
}
