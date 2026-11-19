//! MCP server over stdio: the connection an AI agent talks to.
//!
//! Ten tools, kept small so they cost little of the model's context:
//! `web_read` (the ladder), six browser-session tools (open, snapshot, act,
//! wait, screenshot, close), `identity` (the agent's own email identities),
//! `company` (a Company's own agent through the Personal Agent Protocol)
//! and `tidegate_status`. Every page result says
//! what happened in code-decided fields, and page text arrives between
//! untrusted-content markers.

use std::{collections::HashMap, sync::Arc, time::Duration};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::Mutex,
};
use url::Url;

#[path = "mcp_identity.rs"]
mod identity_tool;
#[path = "mcp_pap.rs"]
mod pap_tool;

use crate::{
    boundary, bridge,
    engines::{agent_browser::AgentBrowser, Engines},
    guard::{self, Policy},
    outcome::{classify, Status},
    policy::{site_of, ActionLog, Sites},
    router::{parse_url, Mode, ReadRequest, Router},
};

/// A browser session: one of tidegate's own browsers, or a tab in the
/// person's browser through the extension.
#[derive(Clone)]
enum Session {
    Agent(String),
    /// `url` is the page the last snapshot showed; asking the tab again
    /// would renumber its refs.
    Mine { tab: i64, refs: Value, url: String },
}

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(150);
const MINE_TIMEOUT: Duration = Duration::from_secs(60);

const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_CHARS: usize = 20_000;
const MAX_CHARS_CEILING: usize = 200_000;
const MAX_SESSIONS: usize = 4;

pub struct Config {
    pub policy: Policy,
    pub stealth_allowed: bool,
}

pub struct Server {
    router: Router,
    config: Config,
    browser: Option<AgentBrowser>,
    sessions: Mutex<HashMap<String, Session>>,
    bridge: bridge::Client,
    sites: Mutex<Sites>,
    log: Mutex<ActionLog>,
    /// One identity action at a time, so vault writes never race.
    vault_lock: Mutex<()>,
    /// Link paths that carry a token (verification links tidegate opened):
    /// replaced in every page result, so the model never sees them.
    redact: Mutex<Vec<String>>,
    /// Personal Agent Protocol Sessions, cursors and access tokens.
    pap: Mutex<pap_tool::PapState>,
}

fn text_result(v: &Value, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": serde_json::to_string_pretty(v).unwrap_or_default() }], "isError": is_error })
}

fn err(code: &str, message: impl Into<String>) -> Value {
    text_result(&json!({ "code": code, "error": message.into() }), true)
}

fn cap(s: &str, max: usize) -> (String, bool) {
    let total = s.chars().count();
    if total <= max {
        (s.to_string(), false)
    } else {
        (s.chars().take(max).collect(), true)
    }
}

fn arg_str<'a>(a: &'a Value, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn max_chars(a: &Value) -> usize {
    a.get("maxChars").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(DEFAULT_MAX_CHARS).min(MAX_CHARS_CEILING)
}

impl Server {
    pub fn new(config: Config, engines: Engines) -> Result<Self, String> {
        let browser = engines
            .agent_browser
            .clone()
            .map(|bin| AgentBrowser::new(bin, engines.browser.clone(), MAX_CHARS_CEILING));
        let router = Router::new(config.policy, engines)?;
        Ok(Self {
            router,
            config,
            browser,
            sessions: Mutex::new(HashMap::new()),
            bridge: bridge::Client::default(),
            sites: Mutex::new(Sites::load()),
            log: Mutex::new(ActionLog::open()),
            vault_lock: Mutex::new(()),
            redact: Mutex::new(Vec::new()),
            pap: Mutex::new(pap_tool::PapState::default()),
        })
    }

    pub fn tools(&self) -> Value {
        let untrusted = boundary::NOTE;
        json!([
            {
                "name": "web_read",
                "description": format!("Read a web page as markdown. Tries the safest route that works: the company's own agent routes are reported, then a plain fetch, then a real browser, then (if enabled) a stealth browser. Returns status (ok, challenged, blocked, not_found, empty, http_error, failed, refused), the route used, every attempt, and what could unlock a failed page. {untrusted}"),
                "inputSchema": { "type": "object", "properties": {
                    "url": { "type": "string" },
                    "mode": { "type": "string", "enum": ["auto", "fetch", "browser"], "description": "auto (default) climbs the ladder; fetch never opens a browser; browser starts there." },
                    "mainOnly": { "type": "boolean", "description": "Drop navigation, headers and footers (default true)." },
                    "maxChars": { "type": "integer", "description": "Cap on returned markdown (default 20000)." }
                }, "required": ["url"] }
            },
            {
                "name": "browser_open",
                "description": format!("Open a page in a browser session that stays open between calls, for pages you need to click, type or sign in to. myBrowser=true uses a tab in the person's own browser, with their logins: they approve each new site, and actions that buy, send or delete; password and payment fields are hidden from you. Returns a session id, the page status, and the interactive elements as refs like @e1. {untrusted}"),
                "inputSchema": { "type": "object", "properties": {
                    "url": { "type": "string" },
                    "myBrowser": { "type": "boolean", "description": "Use the person's own browser (their logins) instead of a separate one." },
                    "session": { "type": "string", "description": "Reuse an open session instead of starting one." }
                }, "required": ["url"] }
            },
            {
                "name": "browser_snapshot",
                "description": format!("The session's current page: interactive elements with refs (default) or the full accessibility tree. Refs change when the page changes; take a new snapshot before reusing them. {untrusted}"),
                "inputSchema": { "type": "object", "properties": {
                    "session": { "type": "string" },
                    "full": { "type": "boolean", "description": "Whole accessibility tree, not only interactive elements." },
                    "maxChars": { "type": "integer" }
                }, "required": ["session"] }
            },
            {
                "name": "browser_act",
                "description": format!("Do one thing in the session and get the new page back. action: click, fill (clear then type), type, press (a key such as Enter, sent to target if given), select, check, uncheck, hover, scroll. target is a ref (@e1) or CSS selector; value is the text, key, option or scroll direction. submit=true presses Enter right after fill/type. Fails instead of pretending when the target is hidden, disabled or covered. {untrusted}"),
                "inputSchema": { "type": "object", "properties": {
                    "session": { "type": "string" },
                    "action": { "type": "string", "enum": ["click", "fill", "type", "press", "select", "check", "uncheck", "hover", "scroll"] },
                    "target": { "type": "string" },
                    "value": { "type": "string" },
                    "submit": { "type": "boolean" }
                }, "required": ["session", "action"] }
            },
            {
                "name": "browser_wait",
                "description": "Wait in the session until some text appears, an element appears, or a number of milliseconds passes (max 30000).",
                "inputSchema": { "type": "object", "properties": {
                    "session": { "type": "string" },
                    "text": { "type": "string" },
                    "selector": { "type": "string" },
                    "ms": { "type": "integer" }
                }, "required": ["session"] }
            },
            {
                "name": "browser_screenshot",
                "description": "A PNG of what the session shows now.",
                "inputSchema": { "type": "object", "properties": { "session": { "type": "string" } }, "required": ["session"] }
            },
            {
                "name": "browser_close",
                "description": "Close a browser session and give its memory back.",
                "inputSchema": { "type": "object", "properties": { "session": { "type": "string" } }, "required": ["session"] }
            },
            identity_tool::tool_schema(),
            pap_tool::tool_schema(),
            {
                "name": "tidegate_status",
                "description": "Which engines and browser tidegate found, its network policy, and open sessions.",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ])
    }

    pub async fn call(&self, name: &str, a: &Value) -> Value {
        match name {
            "web_read" => self.web_read(a).await,
            "browser_open" => self.browser_open(a).await,
            "browser_snapshot" => self.browser_snapshot(a).await,
            "browser_act" => self.browser_act(a).await,
            "browser_wait" => self.browser_wait(a).await,
            "browser_screenshot" => self.browser_screenshot(a).await,
            "browser_close" => self.browser_close(a).await,
            "identity" => self.identity(a).await,
            "company" => self.company(a).await,
            "tidegate_status" => self.status().await,
            other => err("UNKNOWN_TOOL", format!("No tool '{other}'.")),
        }
    }

    async fn web_read(&self, a: &Value) -> Value {
        let Some(url) = arg_str(a, "url") else { return err("BAD_REQUEST", "'url' is required.") };
        let mode = match arg_str(a, "mode").unwrap_or("auto") {
            "fetch" => Mode::Fetch,
            "browser" => Mode::Browser,
            _ => Mode::Auto,
        };
        let req = ReadRequest {
            url: url.to_string(),
            mode,
            main_only: a.get("mainOnly").and_then(Value::as_bool).unwrap_or(true),
            stealth_allowed: self.config.stealth_allowed,
            timeout: Duration::from_secs(30),
        };
        let r = self.router.read(&req).await;
        let (md, truncated) = cap(&r.markdown, max_chars(a));
        let mut out = serde_json::to_value(&r).unwrap_or(Value::Null);
        out["markdownChars"] = json!(r.markdown.chars().count());
        out["truncated"] = json!(truncated);
        if !md.is_empty() {
            out["content"] = json!(boundary::wrap(r.final_url.as_deref().unwrap_or(url), &md));
        }
        text_result(&out, r.status != Status::Ok)
    }

    fn engine(&self) -> Result<&AgentBrowser, Value> {
        self.browser
            .as_ref()
            .ok_or_else(|| err("NO_BROWSER_ENGINE", "agent-browser is not installed; run `tidegate doctor` for setup."))
    }

    async fn session(&self, id: &str) -> Result<Session, Value> {
        self.sessions
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| err("NO_SUCH_SESSION", format!("No open session '{id}'. Open one with browser_open.")))
    }

    async fn session_name(&self, id: &str) -> Result<String, Value> {
        match self.session(id).await? {
            Session::Agent(n) => Ok(n),
            Session::Mine { .. } => Err(err("WRONG_SESSION", "this session is a tab in your browser")),
        }
    }

    async fn new_session_id(&self) -> Result<String, Value> {
        if self.sessions.lock().await.len() >= MAX_SESSIONS {
            return Err(err("TOO_MANY_SESSIONS", format!("At most {MAX_SESSIONS} sessions; close one first.")));
        }
        Ok(format!("s{}", &uuid::Uuid::new_v4().simple().to_string()[..8]))
    }

    // --- the person's own browser -----------------------------------------

    /// Ask the person before the agent uses a site in their browser, unless
    /// they already allowed it. Decided here, in code; the page and the
    /// agent cannot answer for them.
    async fn approve_site(&self, url: &Url, purpose: &str) -> Result<(), Value> {
        let Some(site) = site_of(url) else { return Err(err("BAD_REQUEST", "the URL has no host")) };
        if self.sites.lock().await.allowed(&site) {
            return Ok(());
        }
        let answer = self
            .bridge
            .call("approve", json!({ "kind": "site", "host": site, "description": purpose }), APPROVAL_TIMEOUT)
            .await
            .map_err(|e| err("BROWSER_NOT_CONNECTED", e))?;
        let decision = answer.get("decision").and_then(Value::as_str).unwrap_or("deny");
        self.log.lock().await.record(json!({ "kind": "site-approval", "site": site, "decision": decision }));
        match decision {
            "once" | "always" => {
                self.sites.lock().await.allow(&site, decision == "always");
                Ok(())
            }
            _ => Err(err("USER_DENIED", format!("The person did not allow the agent to use {site}."))),
        }
    }

    /// Turn the extension's page data into the tool result, checking that
    /// the tab is still on an allowed site.
    async fn mine_state(&self, id: &str, tab: i64, data: &Value) -> Value {
        let url = data.get("url").and_then(Value::as_str).unwrap_or("").to_string();
        if let Ok(u) = Url::parse(&url) {
            if matches!(u.scheme(), "http" | "https") {
                let refused = guard::check_url(&u, self.config.policy).err().map(|e| e.0);
                let denied = match refused {
                    Some(r) => Some(r),
                    None => self.approve_site(&u, &format!("The agent's tab moved to {url}. Let it keep using this site?")).await.err().map(|_| "the person did not allow this site".to_string()),
                };
                if let Some(why) = denied {
                    let _ = self.bridge.call("close", json!({ "tabId": tab }), MINE_TIMEOUT).await;
                    self.sessions.lock().await.remove(id);
                    return text_result(&json!({ "session": id, "code": "REFUSED", "error": format!("the tab went to {url} and was closed: {why}") }), true);
                }
            }
        }
        let refs = data.get("refs").cloned().unwrap_or(json!({}));
        if let Some(Session::Mine { refs: r, url: u, .. }) = self.sessions.lock().await.get_mut(id) {
            *r = refs.clone();
            *u = url.clone();
        }
        let title = data.get("title").and_then(Value::as_str).unwrap_or("");
        let text = data.get("text").and_then(Value::as_str).unwrap_or("");
        let (status, reason) = classify(None, &format!("{title}\n{text}"));
        text_result(
            &json!({
                "session": id, "browser": "yours", "url": url, "title": title, "status": status, "reason": reason,
                "refs": refs.as_object().map(|m| m.len()).unwrap_or(0),
                "truncated": data.get("truncated").cloned().unwrap_or(json!(false)),
                "snapshot": boundary::wrap(&url, text),
            }),
            false,
        )
    }

    async fn open_mine(&self, a: &Value, target: Url) -> Value {
        if let Err(e) = self.approve_site(&target, &format!("Open {} in a tidegate tab and read it.", target)).await {
            return e;
        }
        let id = match arg_str(a, "session") {
            Some(id) => id.to_string(),
            None => match self.new_session_id().await {
                Ok(id) => id,
                Err(e) => return e,
            },
        };
        let existing = match self.sessions.lock().await.get(&id) {
            Some(Session::Mine { tab, .. }) => Some(*tab),
            _ => None,
        };
        let res = match existing {
            Some(tab) => self.bridge.call("goto", json!({ "tabId": tab, "url": target.as_str(), "maxChars": max_chars(a) }), MINE_TIMEOUT).await.map(|d| (tab, d)),
            None => self
                .bridge
                .call("open", json!({ "url": target.as_str(), "maxChars": max_chars(a) }), MINE_TIMEOUT)
                .await
                .and_then(|d| d.get("tabId").and_then(Value::as_i64).map(|t| (t, d.clone())).ok_or_else(|| "no tab id".to_string())),
        };
        match res {
            Ok((tab, data)) => {
                self.sessions.lock().await.insert(id.clone(), Session::Mine { tab, refs: json!({}), url: String::new() });
                self.log.lock().await.record(json!({ "kind": "open", "session": id, "url": target.as_str() }));
                self.mine_state(&id, tab, &data).await
            }
            Err(e) => err("BROWSER_NOT_CONNECTED", e),
        }
    }

    fn check_target(&self, url: &str) -> Result<Url, Value> {
        let u = parse_url(url).map_err(|e| err("BAD_REQUEST", e))?;
        guard::check_url(&u, self.config.policy).map_err(|e| err("REFUSED", e.0))?;
        Ok(u)
    }

    /// The page a session shows now, checked against the network policy:
    /// a page that navigated itself somewhere refused is sent to about:blank.
    async fn page_state(&self, ab: &AgentBrowser, name: &str, id: &str, full: bool, max: usize) -> Value {
        let v = self.page_state_inner(ab, name, id, full, max).await;
        self.scrub(v).await
    }

    /// Hide token-carrying link paths in a result.
    async fn scrub(&self, mut v: Value) -> Value {
        let hidden = self.redact.lock().await;
        if hidden.is_empty() {
            return v;
        }
        if let Some(text) = v.pointer("/content/0/text").and_then(Value::as_str) {
            let mut text = text.to_string();
            for h in hidden.iter() {
                text = text.replace(h.as_str(), "/[hidden]");
            }
            v["content"][0]["text"] = json!(text);
        }
        v
    }

    async fn page_state_inner(&self, ab: &AgentBrowser, name: &str, id: &str, full: bool, max: usize) -> Value {
        let url = ab.run(name, &["get", "url"]).await.ok().and_then(|d| d.get("url").and_then(Value::as_str).map(str::to_string));
        if let Some(u) = url.as_deref().and_then(|u| Url::parse(u).ok()) {
            if u.scheme() != "about" {
                if let Err(e) = guard::check_url(&u, self.config.policy) {
                    let _ = ab.run(name, &["open", "about:blank"]).await;
                    return text_result(&json!({ "session": id, "code": "REFUSED", "error": format!("the page went to a refused address and was closed: {}", e.0) }), true);
                }
            }
        }
        let title = ab.run(name, &["get", "title"]).await.ok().and_then(|d| d.get("title").and_then(Value::as_str).map(str::to_string));
        // The page's own text, for an honest status only (not returned): the
        // interactive snapshot leaves out the text of a CAPTCHA or a block page.
        let body_text = ab
            .run(name, &["eval", "(document.body ? document.body.innerText : '').slice(0, 20000)"])
            .await
            .ok()
            .and_then(|d| d.get("result").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        let args: Vec<&str> = if full { vec!["snapshot"] } else { vec!["snapshot", "-i"] };
        match ab.run(name, &args).await {
            Ok(d) => {
                let snap = d.get("snapshot").and_then(Value::as_str).unwrap_or("");
                let refs = d.get("refs").and_then(Value::as_object).map(|m| m.len()).unwrap_or(0);
                let (status, reason) = if body_text.trim().is_empty() && refs == 0 {
                    (Status::Empty, "the page is blank: the site may serve nothing to automated browsers".to_string())
                } else {
                    classify(None, &format!("{}\n{}", title.clone().unwrap_or_default(), body_text))
                };
                let (shown, truncated) = cap(snap, max);
                text_result(
                    &json!({
                        "session": id, "url": url, "title": title, "status": status, "reason": reason,
                        "refs": refs, "truncated": truncated,
                        "snapshot": boundary::wrap(url.as_deref().unwrap_or(""), &shown),
                    }),
                    false,
                )
            }
            Err(e) => err("SNAPSHOT_FAILED", e.0),
        }
    }

    async fn browser_open(&self, a: &Value) -> Value {
        let Some(url) = arg_str(a, "url") else { return err("BAD_REQUEST", "'url' is required.") };
        let target = match self.check_target(url) {
            Ok(u) => u,
            Err(e) => return e,
        };
        let mine = a.get("myBrowser").and_then(Value::as_bool).unwrap_or(false)
            || matches!(arg_str(a, "session"), Some(id) if matches!(self.sessions.lock().await.get(id), Some(Session::Mine { .. })));
        if mine {
            return self.open_mine(a, target).await;
        }
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let fresh = arg_str(a, "session").is_none();
        let (id, name) = match arg_str(a, "session") {
            Some(id) => match self.session_name(id).await {
                Ok(n) => (id.to_string(), n),
                Err(e) => return e,
            },
            None => {
                let id = match self.new_session_id().await {
                    Ok(id) => id,
                    Err(e) => return e,
                };
                let name = format!("tidegate-{id}");
                self.sessions.lock().await.insert(id.clone(), Session::Agent(name.clone()));
                (id, name)
            }
        };
        if let Err(e) = ab.run(&name, &["open", target.as_str()]).await {
            return text_result(&json!({ "session": id, "code": "OPEN_FAILED", "error": e.0 }), true);
        }
        let page = self.page_state(ab, &name, &id, false, max_chars(a)).await;
        // A new session whose page came back walled or blank climbs once to
        // a stealth session (headed, off screen), when stealth is allowed.
        let status = page.pointer("/content/0/text").and_then(Value::as_str).and_then(|t| serde_json::from_str::<Value>(t).ok()).and_then(|v| v.get("status").and_then(Value::as_str).map(str::to_string));
        let walled = matches!(status.as_deref(), Some("challenged" | "blocked" | "empty"));
        if fresh && walled && self.config.stealth_allowed && !crate::engines::agent_browser::is_stealth_session(&name) {
            ab.close(&name).await;
            let stealth = format!("{name}-stealth");
            self.sessions.lock().await.insert(id.clone(), Session::Agent(stealth.clone()));
            if let Err(e) = ab.run(&stealth, &["open", target.as_str()]).await {
                return text_result(&json!({ "session": id, "code": "OPEN_FAILED", "error": e.0 }), true);
            }
            let _ = ab.run(&stealth, &["wait", "1500"]).await;
            let mut again = self.page_state(ab, &stealth, &id, false, max_chars(a)).await;
            identity_tool::tag(&mut again, json!({ "escalated": "stealth", "firstTry": status }));
            return again;
        }
        page
    }

    async fn browser_snapshot(&self, a: &Value) -> Value {
        let id = arg_str(a, "session").unwrap_or("");
        match self.session(id).await {
            Ok(Session::Mine { tab, .. }) => {
                return match self.bridge.call("snapshot", json!({ "tabId": tab, "maxChars": max_chars(a) }), MINE_TIMEOUT).await {
                    Ok(d) => self.mine_state(id, tab, &d).await,
                    Err(e) => err("SNAPSHOT_FAILED", e),
                }
            }
            Err(e) => return e,
            Ok(Session::Agent(_)) => {}
        }
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let id = arg_str(a, "session").unwrap_or("");
        let name = match self.session_name(id).await {
            Ok(n) => n,
            Err(e) => return e,
        };
        let full = a.get("full").and_then(Value::as_bool).unwrap_or(false);
        self.page_state(ab, &name, id, full, max_chars(a)).await
    }

    async fn act_mine(&self, id: &str, tab: i64, refs: &Value, page_url: &str, a: &Value) -> Value {
        let action = arg_str(a, "action").unwrap_or("");
        let target = arg_str(a, "target").map(|t| t.trim_start_matches('@').to_string());
        let needs_target = !matches!(action, "scroll");
        if needs_target && target.is_none() {
            return err("BAD_REQUEST", format!("'target' (a ref such as e3) is required for {action}."));
        }
        let meta = target.as_deref().and_then(|t| refs.get(t)).cloned().unwrap_or(json!({}));
        // A control that can buy, send, delete or sign out is approved by the
        // person each time, with the control's own words shown to them.
        if meta.get("risky").and_then(Value::as_bool).unwrap_or(false) {
            let name = meta.get("name").and_then(Value::as_str).unwrap_or("");
            let site = Url::parse(page_url).ok().and_then(|u| site_of(&u)).unwrap_or_default();
            let description = format!("{action} \"{name}\" on {site}");
            let answer = self
                .bridge
                .call("approve", json!({ "kind": "action", "host": site, "description": description }), APPROVAL_TIMEOUT)
                .await;
            let decision = answer.ok().and_then(|v| v.get("decision").and_then(Value::as_str).map(str::to_string)).unwrap_or_else(|| "deny".into());
            self.log.lock().await.record(json!({ "kind": "action-approval", "session": id, "action": description, "decision": decision }));
            if decision != "once" {
                return err("USER_DENIED", format!("The person did not approve: {description}."));
            }
        }
        let args = json!({
            "tabId": tab, "ref": target, "action": action,
            "value": a.get("value").cloned().unwrap_or(Value::Null),
            "submit": a.get("submit").and_then(Value::as_bool).unwrap_or(false),
        });
        let res = self.bridge.call("act", args, MINE_TIMEOUT).await;
        self.log.lock().await.record(json!({
            "kind": "act", "session": id, "action": action, "target": target,
            "control": meta.get("name"), "ok": res.is_ok(),
        }));
        match res {
            Ok(d) => self.mine_state(id, tab, &d).await,
            Err(e) => {
                let code = if e.starts_with("STALE_REF") {
                    "STALE_REF"
                } else if e.starts_with("SENSITIVE_FIELD") {
                    "SENSITIVE_FIELD"
                } else {
                    "ACTION_FAILED"
                };
                text_result(&json!({ "session": id, "code": code, "error": e }), true)
            }
        }
    }

    async fn browser_act(&self, a: &Value) -> Value {
        let id = arg_str(a, "session").unwrap_or("");
        match self.session(id).await {
            Ok(Session::Mine { tab, refs, url }) => return self.act_mine(id, tab, &refs, &url, a).await,
            Err(e) => return e,
            Ok(Session::Agent(_)) => {}
        }
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let id = arg_str(a, "session").unwrap_or("");
        let name = match self.session_name(id).await {
            Ok(n) => n,
            Err(e) => return e,
        };
        let action = arg_str(a, "action").unwrap_or("");
        let target = arg_str(a, "target").map(|t| if t.starts_with('e') && t[1..].chars().all(|c| c.is_ascii_digit()) { format!("@{t}") } else { t.to_string() });
        let value = a.get("value").and_then(Value::as_str).map(str::to_string);
        let need = |what: &str| err("BAD_REQUEST", format!("'{what}' is required for {action}."));
        let args: Vec<String> = match action {
            "click" | "check" | "uncheck" | "hover" => match &target {
                Some(t) => vec![action.into(), t.clone()],
                None => return need("target"),
            },
            "fill" | "type" | "select" => match (&target, &value) {
                (Some(t), Some(v)) => vec![action.into(), t.clone(), v.clone()],
                (None, _) => return need("target"),
                (_, None) => return need("value"),
            },
            "press" => match &value {
                Some(v) => vec!["press".into(), v.clone()],
                None => return need("value"),
            },
            "scroll" => {
                let dir = value.clone().unwrap_or_else(|| "down".into());
                if !["up", "down", "left", "right"].contains(&dir.as_str()) {
                    return err("BAD_REQUEST", "scroll value must be up, down, left or right.");
                }
                vec!["scroll".into(), dir]
            }
            _ => return err("BAD_REQUEST", "Unknown action."),
        };
        // A key press goes to the named element: focus can move between calls,
        // so "whatever has focus" is not reliable.
        let mut steps: Vec<Vec<String>> = Vec::new();
        if action == "press" {
            if let Some(t) = &target {
                steps.push(vec!["focus".into(), t.clone()]);
            }
        }
        steps.push(args);
        // fill/type with submit presses Enter in the same field at once.
        let submit = a.get("submit").and_then(Value::as_bool).unwrap_or(false);
        if submit && matches!(action, "fill" | "type") {
            steps.push(vec!["press".into(), "Enter".into()]);
        }
        let url_of = |d: Value| d.get("url").and_then(Value::as_str).map(str::to_string);
        let before = if action == "click" { ab.run(&name, &["get", "url"]).await.ok().and_then(url_of) } else { None };
        for step in &steps {
            let argv: Vec<&str> = step.iter().map(String::as_str).collect();
            if let Err(e) = ab.run(&name, &argv).await {
                let msg = e.0;
                let code = if msg.contains("Unknown ref") { "STALE_REF" } else { "ACTION_FAILED" };
                let hint = if code == "STALE_REF" { " Take a new snapshot; refs change when the page changes." } else { "" };
                return text_result(&json!({ "session": id, "code": code, "error": format!("{msg}{hint}") }), true);
            }
        }
        // Let the page react before reading it back: a navigation can start
        // a moment after the click or key press.
        let _ = ab.run(&name, &["wait", "400"]).await;
        let _ = ab.run(&name, &["wait", "--load", "load"]).await;
        // Sites that navigate in the page (GitHub, other single-page apps)
        // change the address a moment later: give a click up to 1.2 s more.
        if let Some(b) = before {
            for _ in 0..4 {
                let now = ab.run(&name, &["get", "url"]).await.ok().and_then(url_of);
                if now.as_deref() != Some(b.as_str()) {
                    let _ = ab.run(&name, &["wait", "--load", "load"]).await;
                    break;
                }
                let _ = ab.run(&name, &["wait", "300"]).await;
            }
        }
        self.page_state(ab, &name, id, false, DEFAULT_MAX_CHARS).await
    }

    async fn browser_wait(&self, a: &Value) -> Value {
        let id = arg_str(a, "session").unwrap_or("");
        let session = match self.session(id).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        if let Session::Mine { tab, .. } = session {
            let ms = a.get("ms").and_then(Value::as_u64).unwrap_or(1000).min(30_000);
            let Some(text) = arg_str(a, "text") else {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                return text_result(&json!({ "session": id, "waited": true }), false);
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(25);
            while std::time::Instant::now() < deadline {
                if let Ok(d) = self.bridge.call("snapshot", json!({ "tabId": tab, "maxChars": 200_000 }), MINE_TIMEOUT).await {
                    if d.get("text").and_then(Value::as_str).unwrap_or("").contains(text) {
                        return text_result(&json!({ "session": id, "waited": true }), false);
                    }
                }
                tokio::time::sleep(Duration::from_millis(800)).await;
            }
            return text_result(&json!({ "session": id, "code": "WAIT_FAILED", "error": format!("'{text}' did not appear in 25 s") }), true);
        }
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let id = arg_str(a, "session").unwrap_or("");
        let name = match self.session_name(id).await {
            Ok(n) => n,
            Err(e) => return e,
        };
        let args: Vec<String> = if let Some(t) = arg_str(a, "text") {
            vec!["wait".into(), "--text".into(), t.into()]
        } else if let Some(s) = arg_str(a, "selector") {
            vec!["wait".into(), s.into()]
        } else {
            let ms = a.get("ms").and_then(Value::as_u64).unwrap_or(1000).min(30_000);
            vec!["wait".into(), ms.to_string()]
        };
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        match ab.run(&name, &argv).await {
            Ok(_) => text_result(&json!({ "session": id, "waited": true }), false),
            Err(e) => text_result(&json!({ "session": id, "code": "WAIT_FAILED", "error": e.0 }), true),
        }
    }

    async fn browser_screenshot(&self, a: &Value) -> Value {
        use std::io::Read;
        match self.session(arg_str(a, "session").unwrap_or("")).await {
            // Capturing a tab in the person's browser would bring it to the
            // front over their work; not offered.
            Ok(Session::Mine { .. }) => return err("NOT_SUPPORTED", "Screenshots are not taken in your own browser; use browser_snapshot."),
            Err(e) => return e,
            Ok(Session::Agent(_)) => {}
        }
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let id = arg_str(a, "session").unwrap_or("");
        let name = match self.session_name(id).await {
            Ok(n) => n,
            Err(e) => return e,
        };
        let path = std::env::temp_dir().join(format!("tidegate-shot-{}.png", uuid::Uuid::new_v4().simple()));
        let p = path.to_string_lossy().to_string();
        if let Err(e) = ab.run(&name, &["screenshot", &p]).await {
            return err("SCREENSHOT_FAILED", e.0);
        }
        let mut bytes = Vec::new();
        let read = std::fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut bytes));
        let _ = std::fs::remove_file(&path);
        if read.is_err() || bytes.is_empty() {
            return err("SCREENSHOT_FAILED", "the screenshot file was not written");
        }
        json!({ "content": [{ "type": "image", "mimeType": "image/png", "data": b64(&bytes) }], "isError": false })
    }

    async fn browser_close(&self, a: &Value) -> Value {
        let id = arg_str(a, "session").unwrap_or("");
        let session = match self.sessions.lock().await.remove(id) {
            Some(s) => s,
            None => return err("NO_SUCH_SESSION", format!("No open session '{id}'.")),
        };
        match session {
            Session::Agent(name) => {
                if let Some(ab) = &self.browser {
                    ab.close(&name).await;
                }
            }
            Session::Mine { tab, .. } => {
                let _ = self.bridge.call("close", json!({ "tabId": tab }), MINE_TIMEOUT).await;
                self.log.lock().await.record(json!({ "kind": "close", "session": id }));
            }
        }
        text_result(&json!({ "session": id, "closed": true }), false)
    }

    async fn status(&self) -> Value {
        let sessions: Vec<String> = self.sessions.lock().await.keys().cloned().collect();
        text_result(
            &json!({
                "version": env!("CARGO_PKG_VERSION"),
                "policy": if self.config.policy == Policy::PublicOnly { "public internet only" } else { "private targets allowed" },
                "stealth": self.config.stealth_allowed,
                "engines": self.router.engines,
                "sessions": sessions,
            }),
            false,
        )
    }

    pub async fn close_all(&self) {
        let sessions: Vec<Session> = self.sessions.lock().await.drain().map(|(_, s)| s).collect();
        for s in sessions {
            match s {
                Session::Agent(name) => {
                    if let Some(ab) = &self.browser {
                        ab.close(&name).await;
                    }
                }
                Session::Mine { tab, .. } => {
                    let _ = self.bridge.call("close", json!({ "tabId": tab }), Duration::from_secs(5)).await;
                }
            }
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Handle one JSON-RPC message; `None` for notifications.
pub async fn handle(server: &Server, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?;
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(json!({}));
    let result = match method {
        "initialize" => json!({
            "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL_VERSION),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "tidegate", "version": env!("CARGO_PKG_VERSION") },
            "instructions": format!("tidegate gives you the web safely. Use web_read to read pages; use browser_* only when you must click, type or sign in. Check status before trusting content. {}", boundary::NOTE)
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": server.tools() }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            server.call(name, &args).await
        }
        _ => return Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("Method not found: {method}") } })),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// Read one line of at most `limit` bytes. `Ok(None)` at end of input;
/// `Ok(Some(Err(())))` for a line that was too long (skipped whole).
pub async fn read_line_capped<R: AsyncBufRead + Unpin>(r: &mut R, limit: usize) -> std::io::Result<Option<Result<String, ()>>> {
    let mut buf = Vec::new();
    let mut too_long = false;
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() && !too_long {
                return Ok(None);
            }
            break;
        }
        let nl = avail.iter().position(|&b| b == b'\n');
        let chunk = &avail[..nl.unwrap_or(avail.len())];
        if !too_long {
            if buf.len() + chunk.len() > limit {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let used = nl.map(|i| i + 1).unwrap_or(avail.len());
        r.consume(used);
        if nl.is_some() {
            break;
        }
    }
    if too_long {
        return Ok(Some(Err(())));
    }
    Ok(Some(Ok(String::from_utf8_lossy(&buf).into_owned())))
}

/// Serve MCP on stdin/stdout until stdin closes.
pub async fn run(server: Arc<Server>) -> Result<(), String> {
    // Browser sessions go through the guard proxy, so the network policy
    // covers what their pages do, not only where they navigate.
    let _ = crate::guard_proxy::ensure(server.config.policy).await;
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    while let Some(line) = read_line_capped(&mut reader, MAX_LINE_BYTES).await.map_err(|e| e.to_string())? {
        let reply = match line {
            Err(()) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "Message too long." } })),
            Ok(line) => {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(line) {
                    Ok(msg) => handle(&server, &msg).await,
                    Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": format!("Parse error: {e}") } })),
                }
            }
        };
        if let Some(reply) = reply {
            let mut out = serde_json::to_vec(&reply).map_err(|e| e.to_string())?;
            out.push(b'\n');
            stdout.write_all(&out).await.map_err(|e| e.to_string())?;
            stdout.flush().await.map_err(|e| e.to_string())?;
        }
    }
    server.close_all().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        let engines = Engines { browser: None, firecrawl: None, agent_browser: None };
        Server::new(Config { policy: Policy::PublicOnly, stealth_allowed: false }, engines).unwrap()
    }

    #[tokio::test]
    async fn ten_small_tools() {
        let s = server();
        let r = handle(&s, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).await.unwrap();
        let tools = r["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 10);
        let size = serde_json::to_string(tools).unwrap().len();
        assert!(size < 13000, "tool list is {size} chars");
    }

    #[tokio::test]
    async fn refusals_and_missing_engines_are_typed() {
        let s = server();
        let r = s.call("web_read", &json!({ "url": "http://127.0.0.1:9/" })).await;
        let body: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["status"], "refused");
        let r = s.call("browser_open", &json!({ "url": "https://example.com" })).await;
        assert!(r["content"][0]["text"].as_str().unwrap().contains("NO_BROWSER_ENGINE"));
        let r = s.call("browser_open", &json!({ "url": "file:///C:/Windows/win.ini" })).await;
        assert_eq!(r["isError"], true);
    }

    #[tokio::test]
    async fn long_lines_are_refused_and_reading_goes_on() {
        let input = format!("{}\n{{\"a\":1}}\n", "x".repeat(100));
        let mut r = tokio::io::BufReader::with_capacity(16, input.as_bytes());
        assert_eq!(read_line_capped(&mut r, 50).await.unwrap(), Some(Err(())));
        assert_eq!(read_line_capped(&mut r, 50).await.unwrap(), Some(Ok("{\"a\":1}".to_string())));
        assert_eq!(read_line_capped(&mut r, 50).await.unwrap(), None);
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(b64(b"Man"), "TWFu");
        assert_eq!(b64(b"Ma"), "TWE=");
        assert_eq!(b64(b"M"), "TQ==");
    }
}
