//! Browser join (spec 6): tidegate's own browser loads the Company's
//! browser-session page, code (not the model) reads the one-time code from
//! that page, authorizes it with the Session header, and the browser submits
//! the form. Never the person's own browser, and never a code from anywhere
//! but the page our browser loaded.

use std::{future::Future, pin::Pin, sync::Arc};

use serde_json::json;
use url::Url;

use super::{
    http::{Req, Transport},
    session::{Client, PapError, Session},
};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// The browser that joins: tidegate's own.
pub trait JoinBrowser: Send + Sync {
    /// Load `url` as a top-level page and return the value of the form's
    /// hidden `code` input, as the page's DOM has it.
    fn load_code<'a>(&'a self, url: &'a Url) -> BoxFut<'a, String>;
    /// Submit that form (with the page's join cookie). Returns the URL the
    /// browser ends up on.
    fn submit<'a>(&'a self) -> BoxFut<'a, String>;
}

/// Join `browser` to the Session, signed out (no token) or signed in with an
/// access token that carries `poppy:browser-sign-in`.
pub async fn join(s: &mut Session, t: &Arc<dyn Transport>, c: &Client, browser: &dyn JoinBrowser, token: Option<&str>) -> Result<String, PapError> {
    if s.company.web_disabled {
        return Err(PapError::Http(format!("{} asks agents not to use a browser on its site", s.company.name)));
    }
    let endpoint = s.company.browser_session.clone().ok_or_else(|| PapError::Http(format!("{} has no browser join", s.company.name)))?;
    let code = browser.load_code(&endpoint).await.map_err(PapError::Http)?;
    if code.is_empty() || code.len() > 512 {
        return Err(PapError::Http("the join page had no code".into()));
    }
    let authorize = Url::parse(&format!("{}/authorize", endpoint.as_str().trim_end_matches('/'))).map_err(|e| PapError::Http(e.to_string()))?;
    let r = s.send(t, c, Req::post_json(authorize, &json!({ "code": code })), token).await?;
    match r.status {
        200..=299 => {}
        403 if r.error_code().as_deref() == Some("insufficient_scope") || r.header("www-authenticate").is_some_and(|h| h.contains("insufficient_scope")) => {
            return Err(PapError::Http("the token lacks poppy:browser-sign-in; join signed out or sign in with that scope".into()))
        }
        s => return Err(PapError::Http(format!("the Company refused the join code (HTTP {s})"))),
    }
    browser.submit().await.map_err(PapError::Http)
}

/// Decode the HTML character references a template may put in the code.
pub fn html_unescape(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let ent = &tail[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The hidden `code` input's value in a join page's HTML.
pub fn code_from_html(html: &str) -> Option<String> {
    let re = regex::Regex::new(r#"(?is)<input\b[^>]*\bname\s*=\s*["']code["'][^>]*>"#).ok()?;
    let tag = re.find(html)?.as_str();
    let v = regex::Regex::new(r#"(?is)\bvalue\s*=\s*["']([^"']*)["']"#).ok()?;
    Some(html_unescape(v.captures(tag)?.get(1)?.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_code_like_a_browser() {
        let page = "<form method=\"post\" action=\"/poppy/browser-session\">\n  <input type=\"hidden\" name=\"code\" value=\"bc&#95;abc&amp;d\">\n</form>";
        assert_eq!(code_from_html(page).as_deref(), Some("bc_abc&d"));
        assert_eq!(html_unescape("a&#x5F;b&unknown;"), "a_b&unknown;");
    }
}
