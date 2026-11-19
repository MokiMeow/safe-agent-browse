//! MCP server over stdio: the connection an AI agent talks to.
//!
//! Eight tools, kept small so they cost little of the model's context:
//! `web_read` (the ladder), five browser-session tools (open, snapshot, act,
//! wait, screenshot, close) and `tidegate_status`. Every page result says
//! what happened in code-decided fields, and page text arrives between
//! untrusted-content markers.

use std::{collections::HashMap, sync::Arc, time::Duration};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::Mutex,
};
use url::Url;

use crate::{
    boundary,
    engines::{agent_browser::AgentBrowser, Engines},
    guard::{self, Policy},
    outcome::{classify, Status},
    router::{parse_url, Mode, ReadRequest, Router},
};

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
    /// tidegate session id -> agent-browser session name.
    sessions: Mutex<HashMap<String, String>>,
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
        Ok(Self { router, config, browser, sessions: Mutex::new(HashMap::new()) })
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
                "description": format!("Open a page in a browser session that stays open between calls, for pages you need to click, type or log in to. Returns a session id, the page status, and the interactive elements as refs like @e1. {untrusted}"),
                "inputSchema": { "type": "object", "properties": {
                    "url": { "type": "string" },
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

    async fn session_name(&self, id: &str) -> Result<String, Value> {
        self.sessions
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| err("NO_SUCH_SESSION", format!("No open session '{id}'. Open one with browser_open.")))
    }

    fn check_target(&self, url: &str) -> Result<Url, Value> {
        let u = parse_url(url).map_err(|e| err("BAD_REQUEST", e))?;
        guard::check_url(&u, self.config.policy).map_err(|e| err("REFUSED", e.0))?;
        Ok(u)
    }

    /// The page a session shows now, checked against the network policy:
    /// a page that navigated itself somewhere refused is sent to about:blank.
    async fn page_state(&self, ab: &AgentBrowser, name: &str, id: &str, full: bool, max: usize) -> Value {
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
        let args: Vec<&str> = if full { vec!["snapshot"] } else { vec!["snapshot", "-i"] };
        match ab.run(name, &args).await {
            Ok(d) => {
                let snap = d.get("snapshot").and_then(Value::as_str).unwrap_or("");
                let refs = d.get("refs").and_then(Value::as_object).map(|m| m.len()).unwrap_or(0);
                let (status, reason) = classify(None, &format!("{}\n{}", title.clone().unwrap_or_default(), snap));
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
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let Some(url) = arg_str(a, "url") else { return err("BAD_REQUEST", "'url' is required.") };
        let target = match self.check_target(url) {
            Ok(u) => u,
            Err(e) => return e,
        };
        let (id, name) = match arg_str(a, "session") {
            Some(id) => match self.session_name(id).await {
                Ok(n) => (id.to_string(), n),
                Err(e) => return e,
            },
            None => {
                let mut s = self.sessions.lock().await;
                if s.len() >= MAX_SESSIONS {
                    return err("TOO_MANY_SESSIONS", format!("At most {MAX_SESSIONS} sessions; close one first."));
                }
                let id = format!("s{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
                let name = format!("tidegate-{id}");
                s.insert(id.clone(), name.clone());
                (id, name)
            }
        };
        if let Err(e) = ab.run(&name, &["open", target.as_str()]).await {
            return text_result(&json!({ "session": id, "code": "OPEN_FAILED", "error": e.0 }), true);
        }
        self.page_state(ab, &name, &id, false, max_chars(a)).await
    }

    async fn browser_snapshot(&self, a: &Value) -> Value {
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

    async fn browser_act(&self, a: &Value) -> Value {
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
        self.page_state(ab, &name, id, false, DEFAULT_MAX_CHARS).await
    }

    async fn browser_wait(&self, a: &Value) -> Value {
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
        let ab = match self.engine() {
            Ok(ab) => ab,
            Err(e) => return e,
        };
        let id = arg_str(a, "session").unwrap_or("");
        let name = match self.sessions.lock().await.remove(id) {
            Some(n) => n,
            None => return err("NO_SUCH_SESSION", format!("No open session '{id}'.")),
        };
        ab.close(&name).await;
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
        let names: Vec<String> = self.sessions.lock().await.drain().map(|(_, n)| n).collect();
        if let Some(ab) = &self.browser {
            for n in names {
                ab.close(&n).await;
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
    async fn eight_small_tools() {
        let s = server();
        let r = handle(&s, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).await.unwrap();
        let tools = r["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 8);
        let size = serde_json::to_string(tools).unwrap().len();
        assert!(size < 9000, "tool list is {size} chars");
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
