//! Conversations with a Company's agent (spec 8): start, send, read events
//! until the Company is no longer working, hand off to a person, close.
//! Request ids are ours and make retries safe (spec 8.3).

use std::sync::Arc;

use serde_json::{json, Value};
use url::Url;

use super::{
    http::{Req, Transport},
    jose::random_id,
    session::{Client, PapError, Session},
};

/// What a read returned, decided by code from the Company's fields.
#[derive(Default, Debug)]
pub struct Reply {
    pub conversation_id: String,
    /// The Company's messages (role "company"), in order.
    pub messages: Vec<Value>,
    /// Scopes the Company asked the User to grant (authorization events).
    pub needs_sign_in: Vec<String>,
    /// The Company asked to talk to the User directly (user_requested).
    pub user_requested: Option<String>,
    pub handoff: String,
    pub responder: String,
    pub closed: bool,
    pub working: bool,
    pub cursor: Option<String>,
}

fn endpoint(s: &Session) -> Result<Url, PapError> {
    s.company.conversation.clone().ok_or_else(|| PapError::Http(format!("{} has no conversation endpoint", s.company.name)))
}

fn path(s: &Session, tail: &str) -> Result<Url, PapError> {
    let e = endpoint(s)?;
    Url::parse(&format!("{}/{tail}", e.as_str().trim_end_matches('/'))).map_err(|e| PapError::Http(e.to_string()))
}

fn message(text: &str, users_own_words: bool) -> Value {
    // `human` only for the User's own words, verbatim (spec 8.8).
    json!({ "author": { "type": if users_own_words { "human" } else { "agent" } }, "text": text })
}

fn http_error(r: &super::http::Resp, what: &str) -> PapError {
    PapError::Http(format!("{what}: HTTP {} {}", r.status, r.error_code().unwrap_or_default()))
}

/// Start a conversation with a first message. Returns the conversation id.
pub async fn start(s: &mut Session, t: &Arc<dyn Transport>, c: &Client, text: &str, users_own_words: bool, token: Option<&str>) -> Result<String, PapError> {
    let body = json!({ "id": random_id(), "message": message(text, users_own_words) });
    let r = s.send(t, c, Req::post_json(endpoint(s)?, &body), token).await?;
    if r.status != 201 && r.status != 200 {
        return Err(http_error(&r, "starting the conversation failed"));
    }
    r.json().and_then(|v| v.get("conversation_id").and_then(Value::as_str).map(str::to_string)).ok_or_else(|| PapError::Http("no conversation_id".into()))
}

pub async fn send(s: &mut Session, t: &Arc<dyn Transport>, c: &Client, conv: &str, text: &str, users_own_words: bool, token: Option<&str>) -> Result<(), PapError> {
    let body = json!({ "id": random_id(), "message": message(text, users_own_words) });
    let r = s.send(t, c, Req::post_json(path(s, &format!("{conv}/messages"))?, &body), token).await?;
    match r.status {
        200..=299 => Ok(()),
        409 if r.error_code().as_deref() == Some("conversation_closed") => Err(PapError::Http("the conversation is closed".into())),
        _ => Err(http_error(&r, "sending the message failed")),
    }
}

/// handoff, handoff/cancel or close.
pub async fn action(s: &mut Session, t: &Arc<dyn Transport>, c: &Client, conv: &str, what: &str, token: Option<&str>) -> Result<(), PapError> {
    let r = s.send(t, c, Req::post_json(path(s, &format!("{conv}/{what}"))?, &json!({ "id": random_id() })), token).await?;
    if (200..300).contains(&r.status) {
        Ok(())
    } else {
        Err(http_error(&r, &format!("{what} failed")))
    }
}

/// Read events from `cursor` until the Company is done working (or `rounds`
/// long-polls pass). Skips event types it does not know (spec 8.5).
#[allow(clippy::too_many_arguments)]
pub async fn read(s: &mut Session, t: &Arc<dyn Transport>, c: &Client, conv: &str, cursor: Option<String>, wait: u64, rounds: usize, token: Option<&str>) -> Result<Reply, PapError> {
    let mut reply = Reply { conversation_id: conv.to_string(), cursor: cursor.clone(), ..Default::default() };
    let mut seen = std::collections::HashSet::new();
    for _ in 0..rounds.max(1) {
        let mut u = path(s, &format!("{conv}/events"))?;
        {
            let mut q = u.query_pairs_mut();
            if let Some(cur) = &reply.cursor {
                q.append_pair("cursor", cur);
            }
            q.append_pair("wait", &wait.to_string());
        }
        let r = s.send(t, c, Req::get(u).header("accept", "application/json"), token).await?;
        if r.status == 410 {
            // cursor_expired: read again from the start.
            reply.cursor = None;
            continue;
        }
        if r.status != 200 {
            return Err(http_error(&r, "reading the conversation failed"));
        }
        let v = r.json().ok_or_else(|| PapError::Http("events are not JSON".into()))?;
        for e in v.get("events").and_then(Value::as_array).into_iter().flatten() {
            let id = e.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if !seen.insert(id) {
                continue;
            }
            match e.get("type").and_then(Value::as_str) {
                Some("message") => {
                    if e.pointer("/message/role").and_then(Value::as_str) == Some("company") {
                        reply.messages.push(e["message"].clone());
                    }
                }
                Some("authorization") => {
                    for sc in e.get("scope").and_then(Value::as_str).unwrap_or("").split_whitespace() {
                        if !reply.needs_sign_in.iter().any(|x| x == sc) {
                            reply.needs_sign_in.push(sc.to_string());
                        }
                    }
                }
                Some("user_requested") => reply.user_requested = Some(e.get("reason").and_then(Value::as_str).unwrap_or("").to_string()),
                _ => {}
            }
        }
        if let Some(cur) = v.get("cursor").and_then(Value::as_str) {
            reply.cursor = Some(cur.to_string());
        }
        let has_more = v.get("has_more").and_then(Value::as_bool).unwrap_or(false);
        // Unknown handoff counts as pending, unknown responder as human (spec 8.7).
        reply.handoff = match v.get("handoff").and_then(Value::as_str) {
            Some("none") => "none".into(),
            _ => "pending".into(),
        };
        reply.responder = match v.get("responder").and_then(Value::as_str) {
            Some("agent") => "agent".into(),
            _ => "human".into(),
        };
        reply.closed = v.get("closed").and_then(Value::as_bool).unwrap_or(false);
        reply.working = v.get("working").and_then(Value::as_bool).unwrap_or(false);
        if has_more {
            continue;
        }
        if !reply.working {
            break;
        }
    }
    Ok(reply)
}

/// The tasks response (spec 9): excluded tasks and the feedback endpoint.
/// Fetched without an access token, even when signed in.
pub async fn tasks(s: &mut Session, t: &Arc<dyn Transport>, c: &Client) -> Result<Option<Value>, PapError> {
    let Some(u) = s.company.tasks.clone() else { return Ok(None) };
    let r = s.send(t, c, Req::get(u).header("accept", "application/json"), None).await?;
    if r.status != 200 {
        return Ok(None);
    }
    let v = r.json();
    if let Some(f) = v.as_ref().and_then(|v| v.pointer("/feedback/endpoint")).and_then(Value::as_str).and_then(|f| Url::parse(f).ok()) {
        s.company.add_destination(&f);
    }
    Ok(v)
}

/// Report a task the Company's interfaces could not do (spec 9.3). No
/// personal data or secrets in the report.
pub async fn feedback(s: &mut Session, t: &Arc<dyn Transport>, c: &Client, endpoint: &Url, task: &str, description: &str) -> Result<Option<Value>, PapError> {
    let task: String = task.chars().take(200).collect();
    let description: String = description.chars().take(2000).collect();
    let r = s.send(t, c, Req::post_json(endpoint.clone(), &json!({ "task": task, "description": description })), None).await?;
    match r.status {
        202 => Ok(None),
        // 200 carries an alternative: the body itself (or under "alternative").
        200 => Ok(r.json().map(|v| v.get("alternative").cloned().unwrap_or(v))),
        _ => Err(http_error(&r, "feedback was not accepted")),
    }
}
