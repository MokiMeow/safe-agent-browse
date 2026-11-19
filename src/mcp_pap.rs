//! The `company` tool: talk to a Company that publishes poppy.json through
//! the Personal Agent Protocol, as the person's agent. Session JWTs,
//! tokens, sign-in codes and browser-join codes stay in code; Company text
//! comes back between untrusted-content markers.

use std::{collections::HashMap, sync::Arc, time::Duration};

use serde_json::{json, Value};
use url::Url;

use super::{arg_str, err, text_result, Server, Session as BrowserSession};
use crate::{
    boundary,
    engines::agent_browser::AgentBrowser,
    pap::{
        self,
        company::Company,
        conversation,
        http::{Guarded, Transport},
        join::{join, BoxFut, JoinBrowser},
        session::{Client, PapError, Session},
        signin,
    },
};

/// Live protocol state for this run: one Session per Company, conversation
/// cursors, and access tokens (memory only).
#[derive(Default)]
pub struct PapState {
    sessions: HashMap<String, Session>,
    cursors: HashMap<String, Option<String>>,
    tokens: HashMap<String, (String, u64, String)>,
}

pub fn tool_schema() -> Value {
    json!({
        "name": "company",
        "description": format!("Work with a company that offers its own agent interface (it publishes /.well-known/poppy.json; web_read reports it). This is the company's sanctioned route: prefer it to browsing. Actions: info (what the company offers, tasks it excludes), ask (message its agent; starts or continues a conversation and returns its replies), read (new replies), handoff (ask for a person), close, signin (the person signs in themselves in their own browser and approves scopes; you never see codes or tokens), signout, join (join one of tidegate's own browser sessions to the company Session, before browsing its site), feedback (report a task its interfaces could not do; no personal data). {}", boundary::NOTE),
        "inputSchema": { "type": "object", "properties": {
            "action": { "type": "string", "enum": ["info", "ask", "read", "handoff", "close", "signin", "signout", "join", "feedback"] },
            "site": { "type": "string", "description": "The company's domain, e.g. www.example.com." },
            "text": { "type": "string", "description": "For ask: the message." },
            "usersOwnWords": { "type": "boolean", "description": "For ask: true only when text is the person's own words, verbatim." },
            "conversation": { "type": "string", "description": "Conversation id from ask, to continue it." },
            "scopes": { "type": "array", "items": { "type": "string" }, "description": "For signin: the fewest scopes the task needs." },
            "session": { "type": "string", "description": "For join: a tidegate browser session (not myBrowser)." },
            "task": { "type": "string" },
            "description": { "type": "string" }
        }, "required": ["action", "site"] }
    })
}

fn pap_err(e: PapError) -> Value {
    match e {
        PapError::NotDestination(_) => err("REFUSED", e.to_string()),
        PapError::InvalidSession(_) => err("SESSION_REFUSED", e.to_string()),
        PapError::VersionUnsupported => err("VERSION_UNSUPPORTED", e.to_string()),
        PapError::Http(m) => err("COMPANY_ERROR", m),
    }
}

/// Company content for the model: text and data, marked untrusted.
fn show_messages(site: &str, msgs: &[Value]) -> Value {
    let body: Vec<String> = msgs
        .iter()
        .map(|m| {
            let mut s = m.get("text").and_then(Value::as_str).unwrap_or("").to_string();
            if let Some(d) = m.get("data") {
                s.push_str(&format!("\n[data] {d}"));
            }
            s
        })
        .collect();
    if body.is_empty() {
        Value::Null
    } else {
        json!(boundary::wrap(&format!("{site} agent"), &body.join("\n---\n")))
    }
}

struct AbJoin<'a> {
    ab: &'a AgentBrowser,
    name: String,
}

impl JoinBrowser for AbJoin<'_> {
    fn load_code<'a>(&'a self, url: &'a Url) -> BoxFut<'a, String> {
        Box::pin(async move {
            self.ab.run(&self.name, &["open", url.as_str()]).await.map_err(|e| e.0)?;
            let d = self.ab.run(&self.name, &["eval", "(document.querySelector('form input[name=code]')||{}).value||''"]).await.map_err(|e| e.0)?;
            Ok(d.get("result").and_then(Value::as_str).unwrap_or("").to_string())
        })
    }
    fn submit<'a>(&'a self) -> BoxFut<'a, String> {
        Box::pin(async move {
            self.ab.run(&self.name, &["eval", "(document.querySelector('form input[name=code]').form).submit(); 'sent'"]).await.map_err(|e| e.0)?;
            let _ = self.ab.run(&self.name, &["wait", "--load", "load"]).await;
            let d = self.ab.run(&self.name, &["get", "url"]).await.map_err(|e| e.0)?;
            Ok(d.get("url").and_then(Value::as_str).unwrap_or("").to_string())
        })
    }
}

/// Open a URL in the person's default browser (their own, for sign-in).
fn open_in_default_browser(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).status();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).status();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).status();
    r.map(|_| ()).map_err(|e| format!("could not open the browser: {e}"))
}

impl Server {
    fn pap_transport(&self) -> Result<Arc<dyn Transport>, Value> {
        Guarded::transport(self.config.policy).map_err(|e| err("COMPANY_ERROR", e))
    }

    /// The Session for a site, made on first use.
    async fn pap_session<'a>(&self, st: &'a mut PapState, t: &Arc<dyn Transport>, client: &Client, site: &str) -> Result<&'a mut Session, Value> {
        let key = site.trim().trim_start_matches("https://").trim_end_matches('/').to_ascii_lowercase();
        if !st.sessions.contains_key(&key) {
            let company = Company::discover(&**t, &key).await.map_err(|e| err("NO_PROTOCOL", e))?;
            let uid = pap::user_id(&company.identifier).map_err(|e| err("VAULT_ERROR", e))?;
            st.sessions.insert(key.clone(), Session::new(company, client, &uid, vec![]));
        }
        Ok(st.sessions.get_mut(&key).expect("just inserted"))
    }

    /// An access token for the Company, refreshing from the vault if needed.
    async fn pap_token(&self, st: &mut PapState, t: &Arc<dyn Transport>, client: &Client, company: &Company) -> Option<String> {
        let now = crate::identity::vault::now();
        if let Some((tok, exp, _)) = st.tokens.get(&company.identifier) {
            if *exp > now + 30 {
                return Some(tok.clone());
            }
        }
        let (_, rec) = pap::load().ok()?;
        let rt = rec.companies.get(&company.identifier)?.refresh_token.clone()?;
        match signin::refresh(company, client, t, &rt).await {
            Ok(tk) => {
                if tk.refresh_token.is_some() {
                    let _ = pap::set_refresh(&company.identifier, tk.refresh_token.clone(), Some(tk.scope.clone()));
                }
                st.tokens.insert(company.identifier.clone(), (tk.access_token.clone(), now + tk.expires_in, tk.scope));
                Some(tk.access_token)
            }
            Err(e) if e.contains("invalid_grant") => {
                // Signed out by the person or the Company (spec 5.5).
                let _ = pap::set_refresh(&company.identifier, None, None);
                None
            }
            Err(_) => None,
        }
    }

    pub(super) async fn company(&self, a: &Value) -> Value {
        let action = arg_str(a, "action").unwrap_or("");
        let Some(site) = arg_str(a, "site") else { return err("BAD_REQUEST", "'site' is required.") };
        let t = match self.pap_transport() {
            Ok(t) => t,
            Err(e) => return e,
        };
        if action == "info" {
            return self.company_info(&t, site).await;
        }
        let (client, _) = match pap::load() {
            Ok(c) => c,
            Err(e) => return err("PAP_NOT_SET_UP", e),
        };
        let mut st = self.pap.lock().await;
        let out = self.company_action(&mut st, &t, &client, site, action, a).await;
        self.log.lock().await.record(json!({ "kind": "company", "action": action, "site": site, "ok": !out.get("isError").and_then(Value::as_bool).unwrap_or(false) }));
        out
    }

    async fn company_info(&self, t: &Arc<dyn Transport>, site: &str) -> Value {
        let c = match Company::discover(&**t, site).await {
            Ok(c) => c,
            Err(e) => return err("NO_PROTOCOL", e),
        };
        let apis: Vec<Value> = c.doc.get("apis").and_then(Value::as_array).into_iter().flatten().map(|x| json!({ "type": x.get("type"), "description": x.get("description") })).collect();
        let signin_types: Vec<&str> = [("authorization_code", "direct"), ("urn:ietf:params:oauth:grant-type:device_code", "device")].iter().filter(|(g, _)| c.grant_supported(g)).map(|(_, n)| *n).collect();
        let configured = pap::load().is_ok();
        // Descriptions and scope texts are the Company's words: marked untrusted.
        let described = json!({ "apis": apis, "scopes": c.doc.pointer("/auth/scopes"), "conversation": c.doc.pointer("/agent/protocols") });
        text_result(
            &json!({
                "company": c.name, "domain": c.domain, "protocolVersion": c.version,
                "conversation": c.conversation.is_some(),
                "browserJoin": c.browser_session.is_some(), "webDisabled": c.web_disabled,
                "signIn": if c.auth_disabled { json!("off") } else { json!(signin_types) },
                "described": boundary::wrap(&format!("{} poppy.json", c.domain), &serde_json::to_string_pretty(&described).unwrap_or_default()),
                "extensions": c.extension_names(),
                "clientSetUp": configured,
                "note": if configured { "Use action=ask to talk to its agent." } else { "The person must run `tidegate pap init` once (needs a domain they control) before ask/signin/join." },
            }),
            false,
        )
    }

    async fn company_action(&self, st: &mut PapState, t: &Arc<dyn Transport>, client: &Client, site: &str, action: &str, a: &Value) -> Value {
        if let Err(e) = self.pap_session(st, t, client, site).await {
            return e;
        }
        let key = site.trim().trim_start_matches("https://").trim_end_matches('/').to_ascii_lowercase();
        let company = st.sessions[&key].company.clone();
        let token = self.pap_token(st, t, client, &company).await;
        let s = st.sessions.get_mut(&key).expect("session");
        let tok = token.as_deref();
        match action {
            "ask" => {
                let Some(text) = arg_str(a, "text") else { return err("BAD_REQUEST", "'text' is required.") };
                let own = a.get("usersOwnWords").and_then(Value::as_bool).unwrap_or(false);
                let conv = match arg_str(a, "conversation") {
                    Some(c) => match conversation::send(s, t, client, c, text, own, tok).await {
                        Ok(()) => c.to_string(),
                        Err(e) => return pap_err(e),
                    },
                    None => match conversation::start(s, t, client, text, own, tok).await {
                        Ok(c) => c,
                        Err(e) => return pap_err(e),
                    },
                };
                self.company_read(st, t, client, &key, &conv, tok).await
            }
            "read" => {
                let Some(conv) = arg_str(a, "conversation") else { return err("BAD_REQUEST", "'conversation' is required.") };
                self.company_read(st, t, client, &key, conv, tok).await
            }
            "handoff" | "close" => {
                let Some(conv) = arg_str(a, "conversation") else { return err("BAD_REQUEST", "'conversation' is required.") };
                if action == "close" {
                    // Read until the Company is done before closing (spec 8.12).
                    let cur = st.cursors.get(conv).cloned().flatten();
                    let s = st.sessions.get_mut(&key).expect("session");
                    let _ = conversation::read(s, t, client, conv, cur, 10, 3, tok).await;
                }
                let s = st.sessions.get_mut(&key).expect("session");
                match conversation::action(s, t, client, conv, action, tok).await {
                    Ok(()) => text_result(&json!({ "conversation": conv, "done": action }), false),
                    Err(e) => pap_err(e),
                }
            }
            "feedback" => {
                let (Some(task), Some(desc)) = (arg_str(a, "task"), arg_str(a, "description")) else { return err("BAD_REQUEST", "'task' and 'description' are required.") };
                let tasks = conversation::tasks(s, t, client).await.ok().flatten();
                let Some(ep) = tasks.as_ref().and_then(|v| v.pointer("/feedback/endpoint")).and_then(Value::as_str).and_then(|u| Url::parse(u).ok()) else {
                    return err("NO_FEEDBACK", "The company does not take feedback reports.");
                };
                match conversation::feedback(s, t, client, &ep, task, desc).await {
                    Ok(alt) => text_result(&json!({ "reported": true, "alternative": alt.map(|v| json!(boundary::wrap(site, &v.to_string()))) }), false),
                    Err(e) => pap_err(e),
                }
            }
            "join" => {
                let Some(bid) = arg_str(a, "session") else { return err("BAD_REQUEST", "'session' (a tidegate browser session) is required.") };
                let name = match self.session(bid).await {
                    Ok(BrowserSession::Agent(n)) => n,
                    Ok(BrowserSession::Mine { .. }) => return err("WRONG_SESSION", "The protocol forbids joining the person's own browser; open a tidegate session with browser_open."),
                    Err(e) => return e,
                };
                let ab = match self.engine() {
                    Ok(ab) => ab,
                    Err(e) => return e,
                };
                let signed_in = st.tokens.get(&company.identifier).map(|(_, _, sc)| sc.split_whitespace().any(|x| x == "poppy:browser-sign-in")).unwrap_or(false);
                let s = st.sessions.get_mut(&key).expect("session");
                let browser = AbJoin { ab, name: name.clone() };
                let mut r = join(s, t, client, &browser, if signed_in { tok } else { None }).await;
                if r.is_err() && signed_in {
                    r = join(s, t, client, &browser, None).await;
                }
                match r {
                    Ok(_) => {
                        let mut page = self.page_state(ab, &name, bid, false, super::DEFAULT_MAX_CHARS).await;
                        super::identity_tool::tag(&mut page, json!({ "joined": company.name, "signedIn": signed_in }));
                        page
                    }
                    Err(e) => pap_err(e),
                }
            }
            "signin" => {
                let scopes: Vec<String> = a.get("scopes").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
                if scopes.is_empty() {
                    return err("BAD_REQUEST", "'scopes' is required: ask only for what the task needs.");
                }
                let pending = match signin::begin(&company, client, &scopes).await {
                    Ok(p) => p,
                    Err(e) => return err("SIGNIN_UNAVAILABLE", e),
                };
                if let Err(e) = open_in_default_browser(pending.authorize_url.as_str()) {
                    return err("SIGNIN_FAILED", e);
                }
                match signin::finish(pending, &company, client, t, Duration::from_secs(300)).await {
                    Ok(tk) => {
                        let now = crate::identity::vault::now();
                        let _ = pap::set_refresh(&company.identifier, tk.refresh_token.clone(), Some(tk.scope.clone()));
                        st.tokens.insert(company.identifier.clone(), (tk.access_token, now + tk.expires_in, tk.scope.clone()));
                        text_result(&json!({ "signedIn": company.name, "granted": tk.scope.split_whitespace().collect::<Vec<_>>() }), false)
                    }
                    Err(e) => err("SIGNIN_FAILED", e),
                }
            }
            "signout" => {
                let rt = pap::load().ok().and_then(|(_, r)| r.companies.get(&company.identifier).and_then(|c| c.refresh_token.clone()));
                if let Some(rt) = rt {
                    let _ = signin::revoke(&company, client, t, &rt).await;
                }
                let _ = pap::set_refresh(&company.identifier, None, None);
                st.tokens.remove(&company.identifier);
                text_result(&json!({ "signedOut": company.name }), false)
            }
            _ => err("BAD_REQUEST", "Unknown action."),
        }
    }

    async fn company_read(&self, st: &mut PapState, t: &Arc<dyn Transport>, client: &Client, key: &str, conv: &str, tok: Option<&str>) -> Value {
        let cur = st.cursors.get(conv).cloned().flatten();
        let s = st.sessions.get_mut(key).expect("session");
        match conversation::read(s, t, client, conv, cur, 20, 4, tok).await {
            Ok(r) => {
                st.cursors.insert(conv.to_string(), r.cursor.clone());
                let mut out = json!({
                    "conversation": conv, "replies": show_messages(key, &r.messages),
                    "working": r.working, "handoff": r.handoff, "responder": r.responder, "closed": r.closed,
                });
                if !r.needs_sign_in.is_empty() {
                    out["needsSignIn"] = json!(r.needs_sign_in);
                    out["next"] = json!("The company needs the person to sign in: use action=signin with these scopes, then ask again in the same conversation.");
                }
                if let Some(reason) = r.user_requested {
                    out["companyWantsThePerson"] = json!(boundary::wrap(key, &reason));
                }
                text_result(&out, false)
            }
            Err(e) => pap_err(e),
        }
    }
}
