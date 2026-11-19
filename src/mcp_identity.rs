//! The `identity` tool: the agent's own email identities, used in
//! tidegate's own browser sessions. Passwords, one-time codes, authenticator
//! secrets and verification-link tokens are typed or opened by code; the
//! model gets addresses, sites and outcomes.

use std::time::Duration;

use serde_json::{json, Value};
use url::Url;

use super::{arg_str, err, text_result, Server, Session, DEFAULT_MAX_CHARS};
use crate::{
    boundary,
    engines::agent_browser::AgentBrowser,
    identity::{
        self, mail, otp, plugin,
        totp::Totp,
        vault::{account_site, new_password, now, Identity, Login, Vault},
    },
};

const MAX_WAIT: u64 = 120;
/// How far back a code or link email may be, for a code that was sent just
/// before the agent asked for it.
const LOOKBACK: u64 = 600;

pub fn tool_schema() -> Value {
    json!({
        "name": "identity",
        "description": "The agent's own email identities, for sign-ups and sites you would rather not give the person's details to. Use them only in tidegate's own browser sessions (not myBrowser). Secrets never reach you: passwords, one-time codes, authenticator codes and verification links are typed or opened for you. Actions: new (make a throwaway inbox), list, inbox (newest mail, codes hidden), read (one message, codes hidden), fill (type into a field: what=email, new_password (makes and saves a strong password for this site; confirmTarget for a repeat box), password (the saved one), code (from the newest email, waits for it), totp (authenticator code)), login (sign in with the saved login on this page), open_link (open the verification link from the newest email in the session), save_authenticator (store the authenticator secret this site shows).",
        "inputSchema": { "type": "object", "properties": {
            "action": { "type": "string", "enum": ["new", "list", "inbox", "read", "fill", "login", "open_link", "save_authenticator"] },
            "identity": { "type": "string", "description": "Identity id from new or list, e.g. agent1." },
            "session": { "type": "string", "description": "Browser session for fill, login, open_link, save_authenticator." },
            "target": { "type": "string", "description": "Field ref (@e3) or CSS selector for fill." },
            "confirmTarget": { "type": "string", "description": "The repeat-password field, for new_password." },
            "what": { "type": "string", "enum": ["email", "new_password", "password", "code", "totp"] },
            "username": { "type": "string", "description": "For new_password when the site uses a username, not the email." },
            "message": { "type": "string", "description": "Message id from inbox, for read, or to pick the email for code/open_link." },
            "from": { "type": "string", "description": "Only use email whose sender contains this, for code/open_link." },
            "waitSeconds": { "type": "integer", "description": "How long to wait for the email (default 60, max 120)." },
            "secret": { "type": "string", "description": "For save_authenticator: the setup key or otpauth:// link the site shows." },
            "label": { "type": "string", "description": "For new: a note for the person, e.g. what it is for." }
        }, "required": ["action"] }
    })
}

fn wait_of(a: &Value, default: u64) -> Duration {
    Duration::from_secs(a.get("waitSeconds").and_then(Value::as_u64).unwrap_or(default).min(MAX_WAIT))
}

fn load_identity(id: Option<&str>) -> Result<Identity, Value> {
    let Some(id) = id else { return Err(err("BAD_REQUEST", "'identity' is required; see action=list or make one with action=new.")) };
    let v = Vault::open_existing().map_err(|e| err("VAULT_ERROR", e))?.ok_or_else(|| err("NO_SUCH_IDENTITY", "There are no identities yet; make one with action=new."))?;
    v.get(id).cloned().ok_or_else(|| err("NO_SUCH_IDENTITY", format!("No identity '{id}'.")))
}

/// Change one identity in the vault and save it.
fn update_identity(id: &str, f: impl FnOnce(&mut Identity)) -> Result<(), String> {
    let mut v = Vault::open()?;
    let ident = v.get_mut(id).ok_or("the identity was removed")?;
    f(ident);
    v.save()
}

fn mark_used(id: &str, message: &str) {
    let _ = update_identity(id, |i| {
        i.used.push(message.to_string());
        let n = i.used.len();
        if n > 200 {
            i.used.drain(..n - 200);
        }
    });
}

impl Server {
    pub(super) async fn identity(&self, a: &Value) -> Value {
        let action = arg_str(a, "action").unwrap_or("");
        let _guard = self.vault_lock.lock().await;
        let out = match action {
            "new" => self.id_new(a).await,
            "list" => match Vault::open_existing() {
                Ok(Some(v)) => text_result(&json!({ "identities": v.data.identities.iter().map(identity::summary).collect::<Vec<_>>() }), false),
                Ok(None) => text_result(&json!({ "identities": [] }), false),
                Err(e) => err("VAULT_ERROR", e),
            },
            "inbox" => self.id_inbox(a).await,
            "read" => self.id_read(a).await,
            "fill" => self.id_fill(a).await,
            "login" => self.id_login(a).await,
            "open_link" => self.id_open_link(a).await,
            "save_authenticator" => self.id_save_totp(a).await,
            _ => err("BAD_REQUEST", "Unknown action."),
        };
        let ok = !out.get("isError").and_then(Value::as_bool).unwrap_or(false);
        self.log.lock().await.record(json!({
            "kind": "identity", "action": action, "identity": arg_str(a, "identity"), "session": arg_str(a, "session"),
            "what": arg_str(a, "what"), "ok": ok,
        }));
        out
    }

    async fn id_new(&self, a: &Value) -> Value {
        match identity::new_throwaway(arg_str(a, "label").unwrap_or("")).await {
            Ok(i) => text_result(
                &json!({ "identity": i.id, "email": i.email, "kind": "throwaway", "note": "A free throwaway inbox. Use it for sign-ups and testing, not for anything the person needs to keep." }),
                false,
            ),
            Err(e) => err("IDENTITY_FAILED", e),
        }
    }

    async fn id_inbox(&self, a: &Value) -> Value {
        let ident = match load_identity(arg_str(a, "identity")) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let start = now();
        let wait = wait_of(a, 0);
        let mut mails = match mail::recent(&ident.mailbox, &ident.email, 10).await {
            Ok(m) => m,
            Err(e) => return err("MAIL_FAILED", e),
        };
        if !wait.is_zero() && !mails.iter().any(|m| m.received + 5 >= start) {
            match mail::wait_for(&ident.mailbox, &ident.email, start, &[], wait, |_| true).await {
                Ok(Some(_)) => mails = mail::recent(&ident.mailbox, &ident.email, 10).await.unwrap_or_default(),
                Ok(None) => {}
                Err(e) => return err("MAIL_FAILED", e),
            }
        }
        let list: Vec<Value> = mails
            .iter()
            .map(|m| {
                json!({
                    "message": m.id, "from": m.from, "subject": otp::mask_subject(&m.subject),
                    "received": mail::age_label(m.received),
                    "hasCode": otp::find_code(&m.subject, &m.text).is_some(),
                    "hasLink": !otp::find_links(m.html.as_deref(), &m.text).is_empty(),
                    "used": ident.used.contains(&m.id),
                })
            })
            .collect();
        text_result(&json!({ "identity": ident.id, "email": ident.email, "messages": list }), false)
    }

    async fn id_read(&self, a: &Value) -> Value {
        let ident = match load_identity(arg_str(a, "identity")) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let Some(want) = arg_str(a, "message") else { return err("BAD_REQUEST", "'message' is required; see action=inbox.") };
        let mails = match mail::recent(&ident.mailbox, &ident.email, 25).await {
            Ok(m) => m,
            Err(e) => return err("MAIL_FAILED", e),
        };
        let Some(m) = mails.into_iter().find(|m| m.id == want) else { return err("NO_SUCH_MESSAGE", format!("No message '{want}' among the newest 25.")) };
        let body: String = otp::mask(&m.subject, &m.text).chars().take(DEFAULT_MAX_CHARS).collect();
        text_result(
            &json!({
                "message": m.id, "from": m.from, "subject": otp::mask_subject(&m.subject), "received": mail::age_label(m.received),
                "text": boundary::wrap(&format!("email from {}", m.from), &body),
                "note": "Codes and verification links are hidden. Use fill what=code or open_link; they are used for you.",
            }),
            false,
        )
    }

    /// The agent session and its current page, for identity actions.
    async fn id_session(&self, a: &Value) -> Result<(&AgentBrowser, String, String, Url), Value> {
        let id = arg_str(a, "session").ok_or_else(|| err("BAD_REQUEST", "'session' is required."))?;
        match self.session(id).await? {
            Session::Mine { .. } => return Err(err("WRONG_SESSION", "Agent identities are used in tidegate's own browser sessions, not in the person's browser.")),
            Session::Agent(_) => {}
        }
        let ab = self.engine()?;
        let name = self.session_name(id).await?;
        let url = ab
            .run(&name, &["get", "url"])
            .await
            .ok()
            .and_then(|d| d.get("url").and_then(Value::as_str).map(str::to_string))
            .and_then(|u| Url::parse(&u).ok())
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .ok_or_else(|| err("NO_PAGE", "The session has no web page open."))?;
        Ok((ab, id.to_string(), name, url))
    }

    fn target_of(a: &Value, key: &str) -> Option<String> {
        arg_str(a, key).map(|t| if t.starts_with('e') && t[1..].chars().all(|c| c.is_ascii_digit()) { format!("@{t}") } else { t.to_string() })
    }

    async fn type_secret(&self, ab: &AgentBrowser, name: &str, target: &str, value: &str) -> Result<(), String> {
        ab.run_secret(name, &[vec!["fill".into(), target.into(), value.into()]], value).await.map(|_| ()).map_err(|e| e.0)
    }

    async fn id_fill(&self, a: &Value) -> Value {
        let ident = match load_identity(arg_str(a, "identity")) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let (ab, id, name, url) = match self.id_session(a).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        let Some(target) = Self::target_of(a, "target") else { return err("BAD_REQUEST", "'target' (the field's ref) is required.") };
        let Some(site) = account_site(&url) else { return err("NO_PAGE", "The page has no host.") };
        let what = arg_str(a, "what").unwrap_or("");
        let result: Result<Value, Value> = match what {
            "email" => self
                .type_secret(ab, &name, &target, &ident.email)
                .await
                .map(|_| json!({ "filled": "email", "email": ident.email }))
                .map_err(|e| err("ACTION_FAILED", e)),
            "new_password" => {
                if ident.logins.contains_key(&site) {
                    return err("LOGIN_EXISTS", format!("{} already has a saved login for {site}; use what=password.", ident.id));
                }
                let password = new_password();
                let username = arg_str(a, "username").unwrap_or(&ident.email).to_string();
                let origin = url.origin().ascii_serialization();
                // Saved before it is typed, so an account made with it is never lost.
                let saved = update_identity(&ident.id, |i| {
                    i.logins.insert(site.clone(), Login { username: username.clone(), password: password.clone(), origin, created: now() });
                });
                if let Err(e) = saved {
                    return err("VAULT_ERROR", e);
                }
                let mut r = self.type_secret(ab, &name, &target, &password).await;
                if r.is_ok() {
                    if let Some(c) = Self::target_of(a, "confirmTarget") {
                        r = self.type_secret(ab, &name, &c, &password).await;
                    }
                }
                r.map(|_| json!({ "filled": "new_password", "site": site, "username": username, "saved": true })).map_err(|e| err("ACTION_FAILED", e))
            }
            "password" => match ident.logins.get(&site) {
                None => Err(err("NO_LOGIN_FOR_SITE", format!("{} has no saved login for {site}. Logins only work on the site they were made for.", ident.id))),
                Some(l) => self.type_secret(ab, &name, &target, &l.password).await.map(|_| json!({ "filled": "password", "site": site })).map_err(|e| err("ACTION_FAILED", e)),
            },
            "totp" => match ident.totp.get(&site).and_then(|s| serde_json::from_str::<Totp>(s).ok()) {
                None => Err(err("NO_AUTHENTICATOR", format!("{} has no authenticator saved for {site}; use action=save_authenticator when the site shows its setup key.", ident.id))),
                Some(t) => {
                    if t.remaining() < 3 {
                        tokio::time::sleep(Duration::from_secs(t.remaining() + 1)).await;
                    }
                    self.type_secret(ab, &name, &target, &t.now()).await.map(|_| json!({ "filled": "totp", "site": site })).map_err(|e| err("ACTION_FAILED", e))
                }
            },
            "code" => self.fill_code(ab, &name, &target, &ident, a).await,
            _ => Err(err("BAD_REQUEST", "'what' must be email, new_password, password, code or totp.")),
        };
        match result {
            Ok(mut v) => {
                v["session"] = json!(id);
                text_result(&v, false)
            }
            Err(e) => e,
        }
    }

    async fn fill_code(&self, ab: &AgentBrowser, name: &str, target: &str, ident: &Identity, a: &Value) -> Result<Value, Value> {
        let from = arg_str(a, "from").map(str::to_ascii_lowercase);
        let want = arg_str(a, "message").map(str::to_string);
        let pick = |m: &mail::Mail| {
            want.as_deref().map_or(true, |w| m.id == w)
                && from.as_deref().map_or(true, |f| m.from.to_ascii_lowercase().contains(f))
                && otp::find_code(&m.subject, &m.text).is_some()
        };
        let since = now().saturating_sub(LOOKBACK);
        let m = mail::wait_for(&ident.mailbox, &ident.email, since, &ident.used, wait_of(a, 60), pick)
            .await
            .map_err(|e| err("MAIL_FAILED", e))?
            .ok_or_else(|| err("NO_CODE_YET", "No email with a code arrived in time. Check the address was typed, ask the site to resend, then try again."))?;
        let code = otp::find_code(&m.subject, &m.text).unwrap_or_default();
        self.type_into_code_box(ab, name, target, &code).await.map_err(|e| err("ACTION_FAILED", e))?;
        mark_used(&ident.id, &m.id);
        Ok(json!({ "filled": "code", "length": code.len(), "from": m.from, "subject": otp::mask_subject(&m.subject), "message": m.id }))
    }

    /// Type a code into one box, or across a row of one-character boxes
    /// that move focus by themselves.
    async fn type_into_code_box(&self, ab: &AgentBrowser, name: &str, target: &str, code: &str) -> Result<(), String> {
        self.type_secret(ab, name, target, code).await?;
        let got = ab.run(name, &["get", "value", target]).await.ok().and_then(|d| d.get("value").and_then(Value::as_str).map(str::to_string)).unwrap_or_default();
        if got == code {
            return Ok(());
        }
        // Split boxes: clear the first, click it, and type key by key.
        let steps = vec![
            vec!["fill".to_string(), target.to_string(), String::new()],
            vec!["click".to_string(), target.to_string()],
            vec!["keyboard".to_string(), "type".to_string(), code.to_string()],
        ];
        ab.run_secret(name, &steps, code).await.map(|_| ()).map_err(|e| e.0)
    }

    async fn id_login(&self, a: &Value) -> Value {
        let ident = match load_identity(arg_str(a, "identity")) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let (ab, id, name, url) = match self.id_session(a).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        let Some(site) = account_site(&url) else { return err("NO_PAGE", "The page has no host.") };
        if !ident.logins.contains_key(&site) {
            return err("NO_LOGIN_FOR_SITE", format!("{} has no saved login for {site}. Logins only work on the site they were made for.", ident.id));
        }
        let grant = match plugin::grant(&ident.id, &site, url.as_str()) {
            Ok(g) => g,
            Err(e) => return err("VAULT_ERROR", e),
        };
        let res = ab
            .run(&name, &["auth", "login", "tidegate-login", "--credential-provider", "tidegate", "--item", &grant, "--no-navigate", "--url", url.as_str()])
            .await;
        plugin::revoke(&grant);
        if let Err(e) = res {
            return text_result(&json!({ "session": id, "code": "LOGIN_FAILED", "error": e.0 }), true);
        }
        let _ = ab.run(&name, &["wait", "800"]).await;
        let _ = ab.run(&name, &["wait", "--load", "load"]).await;
        let mut page = self.page_state(ab, &name, &id, false, DEFAULT_MAX_CHARS).await;
        tag(&mut page, json!({ "loggedInAs": ident.id, "site": site }));
        page
    }

    async fn id_open_link(&self, a: &Value) -> Value {
        let ident = match load_identity(arg_str(a, "identity")) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let (ab, id, name, _url) = match self.id_session(a).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        let from = arg_str(a, "from").map(str::to_ascii_lowercase);
        let want = arg_str(a, "message").map(str::to_string);
        let pick = |m: &mail::Mail| {
            want.as_deref().map_or(true, |w| m.id == w)
                && from.as_deref().map_or(true, |f| m.from.to_ascii_lowercase().contains(f))
                && !otp::find_links(m.html.as_deref(), &m.text).is_empty()
        };
        let since = now().saturating_sub(LOOKBACK);
        let m = match mail::wait_for(&ident.mailbox, &ident.email, since, &ident.used, wait_of(a, 60), pick).await {
            Ok(Some(m)) => m,
            Ok(None) => return err("NO_LINK_YET", "No email with a verification link arrived in time."),
            Err(e) => return err("MAIL_FAILED", e),
        };
        let link = otp::find_links(m.html.as_deref(), &m.text).into_iter().next().unwrap_or_default();
        let target = match self.check_target(&link) {
            Ok(u) => u,
            Err(e) => return e,
        };
        // The link's path and query carry its token: opened over stdin, and
        // hidden from every page result after this.
        let secret_part = format!("{}{}", target.path(), target.query().map(|q| format!("?{q}")).unwrap_or_default());
        if secret_part.len() >= 8 {
            self.redact.lock().await.push(secret_part.clone());
        }
        if let Err(e) = ab.run_secret(&name, &[vec!["open".into(), target.to_string()]], &secret_part).await {
            return text_result(&json!({ "session": id, "code": "OPEN_FAILED", "error": e.0.replace(target.as_str(), "[link]") }), true);
        }
        mark_used(&ident.id, &m.id);
        let mut page = self.page_state(ab, &name, &id, false, DEFAULT_MAX_CHARS).await;
        tag(&mut page, json!({ "openedLinkFrom": m.from, "linkHost": target.host_str() }));
        page
    }

    async fn id_save_totp(&self, a: &Value) -> Value {
        let ident = match load_identity(arg_str(a, "identity")) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let (_, id, _, url) = match self.id_session(a).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        let Some(site) = account_site(&url) else { return err("NO_PAGE", "The page has no host.") };
        let Some(secret) = arg_str(a, "secret") else { return err("BAD_REQUEST", "'secret' (the setup key or otpauth:// link) is required.") };
        let t = match Totp::parse(secret) {
            Ok(t) => t,
            Err(e) => return err("BAD_SECRET", e),
        };
        let stored = serde_json::to_string(&t).unwrap_or_default();
        if let Err(e) = update_identity(&ident.id, |i| {
            i.totp.insert(site.clone(), stored);
        }) {
            return err("VAULT_ERROR", e);
        }
        text_result(&json!({ "session": id, "saved": "authenticator", "site": site, "next": "Use fill what=totp on the code box to finish setup." }), false)
    }
}

/// Add fields to a tool result's JSON text.
pub(super) fn tag(result: &mut Value, extra: Value) {
    let Some(text) = result.pointer("/content/0/text").and_then(Value::as_str) else { return };
    let Ok(mut v) = serde_json::from_str::<Value>(text) else { return };
    if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in e {
            o.insert(k.clone(), val.clone());
        }
    }
    result["content"][0]["text"] = json!(serde_json::to_string_pretty(&v).unwrap_or_default());
}
