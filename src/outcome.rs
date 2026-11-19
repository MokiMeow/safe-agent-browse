//! What happened when tidegate tried to get a page, decided by code.
//!
//! Every result carries one `Status`, the reason, and the list of routes
//! tried. An agent can stop retrying a page that cannot work (blocked, not
//! found) and trust one that passed every check. The checks are on text the
//! page controls, so a hostile page can pass them: they catch blocks and
//! errors, not lies.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Real content: a 2xx page, not a bot check, with visible text.
    Ok,
    /// A bot check or challenge page ("Just a moment...", a CAPTCHA).
    Challenged,
    /// Refused outright (401, 403, 429, 451, 503 with no content).
    Blocked,
    /// The page does not exist (404, 410).
    NotFound,
    /// The page loaded but has no visible text (an empty JavaScript shell).
    Empty,
    /// Another HTTP error.
    HttpError,
    /// The request failed: network, timeout, engine missing.
    Failed,
    /// tidegate refused the target itself (private address, bad scheme).
    /// Final: no other route may try it.
    Refused,
}

impl Status {
    /// Whether a stronger route (browser, stealth) might do better.
    pub fn worth_escalating(self) -> bool {
        matches!(self, Status::Challenged | Status::Blocked | Status::Empty | Status::Failed)
    }
}

/// One route tried for a page and how it went.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attempt {
    pub route: String,
    pub status: Status,
    pub reason: String,
    pub ms: u64,
}

/// Phrases that mark a bot check or refusal page. Lowercase.
const BOT_CHECK_PHRASES: &[&str] = &[
    "verify you are human",
    "verifying you are human",
    "prove your humanity",
    "checking your browser",
    "verifying your browser",
    "quick browser check",
    "security checkpoint",
    "performing security verification",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "are you a robot",
    "unusual traffic",
    "pardon our interruption",
    "please enable js and disable any ad blocker",
    "just a moment...",
    "press & hold",
    "press and hold to confirm",
    "you've been blocked",
    "access denied",
    "request unsuccessful. incapsula",
    "captcha",
    // AWS WAF (IMDb) and edge block pages (eBay).
    "confirm you are human",
    "complete the security check",
    "verifies that you are not a bot",
    "something went wrong on our end",
    // Image challenges (DuckDuckGo and similar).
    "made by a human",
    "complete the following challenge",
    "select all squares",
    "select all images",
];

/// True when a short page reads like a bot check or a refusal. Long pages
/// that merely mention "captcha" are content.
pub fn looks_like_bot_check(text: &str) -> bool {
    if visible_chars(text) > 2500 {
        return false;
    }
    let lower = text.to_lowercase();
    BOT_CHECK_PHRASES.iter().any(|p| lower.contains(p))
}

/// Characters a reader would see: not whitespace, and not the addresses of
/// markdown images and links (an inline base64 image is not content).
pub fn visible_chars(text: &str) -> usize {
    use std::sync::OnceLock;
    static IMG: OnceLock<regex::Regex> = OnceLock::new();
    static LINK: OnceLock<regex::Regex> = OnceLock::new();
    let img = IMG.get_or_init(|| regex::Regex::new(r"!\[[^\]]*\]\((?:<[^>]*>|[^)]*)\)").expect("valid regex"));
    let link = LINK.get_or_init(|| regex::Regex::new(r"\]\((?:<[^>]*>|[^)]*)\)").expect("valid regex"));
    let no_img = img.replace_all(text, "");
    let no_links = link.replace_all(&no_img, "]");
    no_links.chars().filter(|c| !c.is_whitespace()).count()
}

/// Classify a fetched or rendered page.
pub fn classify(http_status: Option<u16>, text: &str) -> (Status, String) {
    let bot = looks_like_bot_check(text);
    let visible = visible_chars(text);
    if let Some(code) = http_status {
        match code {
            404 | 410 => return (Status::NotFound, format!("status {code}")),
            401 | 403 | 407 | 429 | 451 | 503 if bot || visible < 500 => {
                return (if bot { Status::Challenged } else { Status::Blocked }, format!("status {code}"))
            }
            // A challenge cleared in a browser leaves the first response's
            // 403/503 behind while the page now holds real content.
            403 | 429 | 503 => {}
            c if !(200..400).contains(&c) => return (Status::HttpError, format!("status {code}")),
            _ => {}
        }
    }
    if bot {
        return (Status::Challenged, "the page is a bot check".into());
    }
    if visible == 0 {
        return (Status::Empty, "the page has no visible text".into());
    }
    (Status::Ok, "real content".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        let article = "word ".repeat(400);
        assert_eq!(classify(Some(200), &article).0, Status::Ok);
        assert_eq!(classify(Some(404), "Not found").0, Status::NotFound);
        assert_eq!(classify(Some(403), "").0, Status::Blocked);
        assert_eq!(classify(Some(403), "Just a moment... checking your browser").0, Status::Challenged);
        assert_eq!(classify(Some(200), "Reddit - Prove your humanity").0, Status::Challenged);
        assert_eq!(classify(Some(200), "   ").0, Status::Empty);
        assert_eq!(classify(Some(500), "oops").0, Status::HttpError);
        // A cleared challenge: 403 seen first, real content now.
        assert_eq!(classify(Some(403), &article).0, Status::Ok);
        // A long article that mentions captcha is content.
        let long = format!("{} captcha {}", "text ".repeat(800), "more ".repeat(10));
        assert_eq!(classify(Some(200), &long).0, Status::Ok);
    }

    #[test]
    fn escalation() {
        assert!(Status::Challenged.worth_escalating());
        assert!(Status::Empty.worth_escalating());
        assert!(!Status::NotFound.worth_escalating());
        assert!(!Status::Ok.worth_escalating());
    }
}
