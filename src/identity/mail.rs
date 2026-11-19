//! Reading the agent's mail: throwaway inboxes on a mail.tm-compatible
//! service, and any IMAP mailbox the person set up for the agent.
//!
//! Only the agent's own mailboxes are read. Nothing about the person is sent
//! to these services.

use std::{sync::Arc, time::Duration};

use futures_util::TryStreamExt;
use serde_json::{json, Value};

use super::vault::{now, random_local_part, Mailbox};

pub const MAILTM_BASE: &str = "https://api.mail.tm";
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// One email, as tidegate uses it.
#[derive(Clone)]
pub struct Mail {
    pub id: String,
    pub from: String,
    pub subject: String,
    /// Unix seconds.
    pub received: u64,
    pub text: String,
    pub html: Option<String>,
}

fn http() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent(concat!("tidegate/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

/// mail.tm answers either a plain JSON array or a hydra collection.
fn members(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        Value::Object(mut o) => match o.remove("hydra:member") {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn parse_time(s: &str) -> u64 {
    // RFC 3339, e.g. 2026-11-19T10:15:00+00:00.
    mail_parser::DateTime::parse_rfc3339(s).map(|d| d.to_timestamp().max(0) as u64).unwrap_or(0)
}

/// Create a throwaway inbox. Returns (address, mailbox).
pub async fn create_throwaway(base: &str) -> Result<(String, Mailbox), String> {
    let c = http()?;
    let domains: Value = c
        .get(format!("{base}/domains"))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("the inbox service did not answer: {e}"))?
        .json()
        .await
        .map_err(|e| format!("the inbox service sent something unexpected: {e}"))?;
    let domain = members(domains)
        .into_iter()
        .find(|d| d.get("isActive").and_then(Value::as_bool).unwrap_or(true) && !d.get("isPrivate").and_then(Value::as_bool).unwrap_or(false))
        .and_then(|d| d.get("domain").and_then(Value::as_str).map(str::to_string))
        .ok_or("the inbox service has no public domain right now")?;
    let address = format!("{}@{domain}", random_local_part(12));
    let password = super::vault::new_password();
    let r = c
        .post(format!("{base}/accounts"))
        .header("Accept", "application/json")
        .json(&json!({ "address": address, "password": password }))
        .send()
        .await
        .map_err(|e| format!("could not create the inbox: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("the inbox service refused to create an inbox (HTTP {})", r.status().as_u16()));
    }
    let acct: Value = r.json().await.map_err(|e| e.to_string())?;
    let account_id = acct.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    Ok((address, Mailbox::Mailtm { base: base.to_string(), account_id, password }))
}

async fn mailtm_token(c: &reqwest::Client, base: &str, address: &str, password: &str) -> Result<String, String> {
    let r = c
        .post(format!("{base}/token"))
        .header("Accept", "application/json")
        .json(&json!({ "address": address, "password": password }))
        .send()
        .await
        .map_err(|e| format!("the inbox service did not answer: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("could not sign in to the inbox (HTTP {})", r.status().as_u16()));
    }
    let v: Value = r.json().await.map_err(|e| e.to_string())?;
    v.get("token").and_then(Value::as_str).map(str::to_string).ok_or_else(|| "the inbox service gave no token".into())
}

/// Sign-in tokens by address, reused for 10 minutes: polling for a code
/// must not ask the service for a new token every few seconds.
fn token_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, (String, u64)>> {
    static C: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, (String, u64)>>> = std::sync::OnceLock::new();
    C.get_or_init(Default::default)
}

async fn cached_token(c: &reqwest::Client, base: &str, address: &str, password: &str, fresh: bool) -> Result<String, String> {
    let key = format!("{base}|{address}");
    if !fresh {
        if let Some((t, at)) = token_cache().lock().ok().and_then(|m| m.get(&key).cloned()) {
            if now().saturating_sub(at) < 600 {
                return Ok(t);
            }
        }
    }
    let t = mailtm_token(c, base, address, password).await?;
    if let Ok(mut m) = token_cache().lock() {
        m.insert(key, (t.clone(), now()));
    }
    Ok(t)
}

/// GET a JSON document, waiting out a rate limit once.
async fn get_json(c: &reqwest::Client, url: &str, token: &str) -> Result<Value, (u16, String)> {
    for attempt in 0..2 {
        let r = c.get(url).header("Accept", "application/json").bearer_auth(token).send().await.map_err(|e| (0, format!("the inbox service did not answer: {e}")))?;
        let status = r.status().as_u16();
        if status == 429 && attempt == 0 {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        if !r.status().is_success() {
            return Err((status, format!("the inbox service answered HTTP {status}")));
        }
        return r.json().await.map_err(|e| (status, format!("the inbox service sent something unexpected: {e}")));
    }
    Err((429, "the inbox service is rate limiting; try again shortly".into()))
}

async fn mailtm_recent(base: &str, address: &str, password: &str, limit: usize) -> Result<Vec<Mail>, String> {
    let c = http()?;
    let mut token = cached_token(&c, base, address, password, false).await?;
    let url = format!("{base}/messages?page=1");
    let list = match get_json(&c, &url, &token).await {
        Ok(v) => v,
        Err((401, _)) => {
            token = cached_token(&c, base, address, password, true).await?;
            get_json(&c, &url, &token).await.map_err(|e| e.1)?
        }
        Err(e) => return Err(e.1),
    };
    let mut out = Vec::new();
    for m in members(list).into_iter().take(limit) {
        let Some(id) = m.get("id").and_then(Value::as_str) else { continue };
        let Ok(full) = get_json(&c, &format!("{base}/messages/{id}"), &token).await else { continue };
        let html = match full.get("html") {
            Some(Value::Array(parts)) => Some(parts.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")),
            Some(Value::String(s)) => Some(s.clone()),
            _ => None,
        }
        .filter(|h| !h.is_empty());
        let mut text = full.get("text").and_then(Value::as_str).unwrap_or_default().to_string();
        if text.trim().is_empty() {
            if let Some(h) = &html {
                text = crate::markdown::to_markdown(h, false).markdown;
            }
        }
        out.push(Mail {
            id: format!("m-{id}"),
            from: m.pointer("/from/address").and_then(Value::as_str).unwrap_or_default().to_string(),
            subject: m.get("subject").and_then(Value::as_str).unwrap_or_default().to_string(),
            received: m.get("createdAt").and_then(Value::as_str).map(parse_time).unwrap_or(0),
            text,
            html,
        });
    }
    Ok(out)
}

/// Remove a throwaway inbox from the service.
pub async fn delete_throwaway(mailbox: &Mailbox, address: &str) -> Result<(), String> {
    let Mailbox::Mailtm { base, account_id, password } = mailbox else { return Ok(()) };
    let c = http()?;
    let token = mailtm_token(&c, base, address, password).await?;
    let r = c.delete(format!("{base}/accounts/{account_id}")).bearer_auth(&token).send().await.map_err(|e| e.to_string())?;
    if r.status().is_success() || r.status().as_u16() == 404 {
        Ok(())
    } else {
        Err(format!("the inbox service did not delete the inbox (HTTP {})", r.status().as_u16()))
    }
}

fn tls_config() -> Arc<tokio_rustls::rustls::ClientConfig> {
    let mut roots = tokio_rustls::rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    // A self-hosted mail server signed by a private CA: trust that one CA
    // too. Certificates are still checked; nothing turns checking off.
    if let Some(path) = std::env::var_os("TIDEGATE_EXTRA_CA") {
        use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer};
        if let Ok(certs) = CertificateDer::pem_file_iter(&path) {
            for c in certs.flatten() {
                let _ = roots.add(c);
            }
        }
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn parse_mime(id: String, raw: &[u8], internal: u64) -> Mail {
    let msg = mail_parser::MessageParser::default().parse(raw);
    let Some(msg) = msg else {
        return Mail { id, from: String::new(), subject: String::new(), received: internal, text: String::new(), html: None };
    };
    let from = msg.from().and_then(|f| f.first()).and_then(|a| a.address()).unwrap_or_default().to_string();
    let subject = msg.subject().unwrap_or_default().to_string();
    let html = msg.body_html(0).map(|h| h.into_owned());
    let mut text = msg.body_text(0).map(|t| t.into_owned()).unwrap_or_default();
    if text.trim().is_empty() {
        if let Some(h) = &html {
            text = crate::markdown::to_markdown(h, false).markdown;
        }
    }
    let received = msg.date().map(|d| d.to_timestamp().max(0) as u64).filter(|t| *t > 0).unwrap_or(internal);
    Mail { id, from, subject, received, text, html }
}

/// Connect, sign in, and run `f` on the IMAP session.
async fn imap_recent(host: &str, port: u16, username: &str, password: &str, limit: usize) -> Result<Vec<Mail>, String> {
    let tcp = tokio::time::timeout(HTTP_TIMEOUT, tokio::net::TcpStream::connect((host, port)))
        .await
        .map_err(|_| "the mail server did not answer in time".to_string())?
        .map_err(|e| format!("could not reach the mail server: {e}"))?;
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| "bad mail server name".to_string())?;
    let tls = tokio_rustls::TlsConnector::from(tls_config())
        .connect(name, tcp)
        .await
        .map_err(|e| format!("secure connection to the mail server failed: {e}"))?;
    let mut client = async_imap::Client::new(tls);
    let _greeting = client.read_response().await;
    let mut session = client.login(username, password).await.map_err(|(e, _)| format!("mail server sign-in failed: {e}"))?;
    let mbox = session.select("INBOX").await.map_err(|e| format!("could not open the inbox: {e}"))?;
    let total = mbox.exists;
    let mut out = Vec::new();
    if total > 0 {
        let first = total.saturating_sub(limit as u32 - 1).max(1);
        let set = format!("{first}:{total}");
        let fetches: Vec<_> = session
            .fetch(&set, "(UID INTERNALDATE BODY.PEEK[])")
            .await
            .map_err(|e| format!("could not read the inbox: {e}"))?
            .try_collect()
            .await
            .map_err(|e| format!("could not read the inbox: {e}"))?;
        for f in fetches.iter().rev() {
            let Some(body) = f.body() else { continue };
            let internal = f.internal_date().map(|d| d.timestamp().max(0) as u64).unwrap_or(0);
            let id = format!("i-{}", f.uid.unwrap_or(f.message));
            out.push(parse_mime(id, body, internal));
        }
    }
    let _ = session.logout().await;
    Ok(out)
}

/// The newest messages in an identity's mailbox, newest first.
pub async fn recent(mailbox: &Mailbox, address: &str, limit: usize) -> Result<Vec<Mail>, String> {
    let mut mails = match mailbox {
        Mailbox::Mailtm { base, password, .. } => mailtm_recent(base, address, password, limit).await?,
        Mailbox::Imap { host, port, username, password } => imap_recent(host, *port, username, password, limit).await?,
    };
    mails.sort_by_key(|m| std::cmp::Reverse(m.received));
    Ok(mails)
}

/// Wait up to `wait` for a message received at or after `since` that `pick`
/// accepts and that was not used before. Checks every few seconds.
pub async fn wait_for<F>(mailbox: &Mailbox, address: &str, since: u64, used: &[String], wait: Duration, mut pick: F) -> Result<Option<Mail>, String>
where
    F: FnMut(&Mail) -> bool,
{
    let deadline = std::time::Instant::now() + wait;
    let mut last_err = None;
    let mut any_ok = false;
    loop {
        // A passing network error or rate limit does not end the wait.
        match recent(mailbox, address, 10).await {
            Ok(mails) => {
                any_ok = true;
                if let Some(m) = mails.into_iter().find(|m| m.received + 5 >= since && !used.contains(&m.id) && pick(m)) {
                    return Ok(Some(m));
                }
            }
            Err(e) => last_err = Some(e),
        }
        if std::time::Instant::now() >= deadline {
            return match (any_ok, last_err) {
                (false, Some(e)) => Err(e),
                _ => Ok(None),
            };
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
}

pub fn age_label(received: u64) -> String {
    let s = now().saturating_sub(received);
    match s {
        0..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        3600..=86399 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_multipart_email() {
        let raw = b"From: Example <noreply@example.com>\r\nTo: a@b.c\r\nSubject: Your code\r\nDate: Thu, 19 Nov 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nYour code is 482=\r\n913.\r\n--XX\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Your code is <b>482913</b>.</p>\r\n--XX--\r\n";
        let m = parse_mime("i-1".into(), raw, 0);
        assert_eq!(m.from, "noreply@example.com");
        assert_eq!(m.subject, "Your code");
        assert!(m.text.contains("482913"), "{}", m.text);
        assert!(m.html.unwrap().contains("<b>482913</b>"));
        assert_eq!(m.received, 1_795_082_400);
    }

    #[test]
    fn reads_both_collection_shapes() {
        assert_eq!(members(json!([{ "a": 1 }])).len(), 1);
        assert_eq!(members(json!({ "hydra:member": [{ "a": 1 }, { "a": 2 }] })).len(), 2);
        assert_eq!(parse_time("2026-11-19T10:00:00+00:00"), 1_795_082_400);
    }
}
