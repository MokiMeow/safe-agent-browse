//! Find the one-time code or the verification link in an email, and hide
//! both before an email's text is shown to the model.
//!
//! The rules are plain scoring in code: a number counts as a code when it
//! sits near words like "code", "OTP" or "verify", and does not look like a
//! price, a date, a phone number or an order number.

use std::sync::OnceLock;

use regex::Regex;
use url::Url;

fn url_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"https?://[^\s<>"'\)\]]+"#).expect("valid regex"))
}

fn candidate_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(?:\d{3}[ -]\d{3}|\d{4,8}|[A-Z0-9]{5,8})\b").expect("valid regex"))
}

fn anchor_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?is)<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>"#).expect("valid regex"))
}

fn tag_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?s)<[^>]*>").expect("valid regex"))
}

const CODE_WORDS: &[&str] = &[
    "code", "otp", "one-time", "one time", "verification", "verify", "passcode", "pin", "security", "confirm",
    "authentication", "log in", "login", "sign in", "sign-in", "2fa", "two-factor", "do not share", "don't share",
    "valid for", "expires", "कोड", "ओटीपी",
];
const NOT_CODE_WORDS: &[&str] = &[
    "order", "invoice", "ref", "reference", "account no", "a/c", "ticket", "booking", "pnr", "transaction", "txn",
    "amount", "total", "price", "phone", "call", "tracking", "zip", "pin code", "pincode", "postal",
];

fn window(text: &str, start: usize, end: usize) -> &str {
    let mut s = start.min(text.len());
    while !text.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = end.min(text.len());
    while !text.is_char_boundary(e) {
        e += 1;
    }
    &text[s..e]
}

/// Replace URLs with spaces of the same byte length, so a token inside a link
/// is never read as a code and positions stay put.
fn blank_urls(text: &str) -> String {
    url_re().replace_all(text, |c: &regex::Captures| " ".repeat(c[0].len())).into_owned()
}

/// Score each code-looking token in `subject` + `text`; returns
/// (start, end, token, score) in the blanked combined text.
fn scored(subject: &str, text: &str) -> (String, Vec<(usize, usize, String, i32)>) {
    let combined = blank_urls(&format!("{subject}\n{text}"));
    let lower = combined.to_ascii_lowercase();
    let subject_lower = subject.to_ascii_lowercase();
    let mut out = Vec::new();
    for m in candidate_re().find_iter(&combined) {
        let tok = m.as_str();
        let digits_only: String = tok.chars().filter(char::is_ascii_digit).collect();
        let has_letter = tok.chars().any(|c| c.is_ascii_alphabetic());
        if has_letter && (digits_only.is_empty() || tok.chars().any(|c| c.is_ascii_lowercase())) {
            continue; // a word, not a code
        }
        let before = window(&combined, m.start().saturating_sub(4), m.start());
        let after = window(&combined, m.end(), m.end() + 2);
        let prev = before.chars().last();
        let next = after.chars().next();
        let next2 = after.chars().nth(1);
        // Part of a price, a decimal, a date, a time or a longer number.
        if matches!(prev, Some('$' | '₹' | '€' | '£' | '#' | '/' | ':' | '.' | ',' | '+'))
            || matches!(next, Some('%' | '/' | ':'))
            || (matches!(next, Some('.' | ',')) && next2.is_some_and(|c| c.is_ascii_digit()))
        {
            continue;
        }
        let bl = before.to_ascii_lowercase();
        if bl.ends_with("rs ") || bl.ends_with("rs.") || bl.ends_with("inr ") || bl.ends_with("usd ") {
            continue;
        }
        // A phone number: many digits packed around the token.
        let around = window(&combined, m.start().saturating_sub(8), m.end() + 8);
        if around.chars().filter(char::is_ascii_digit).count() >= 10 {
            continue;
        }
        let mut score = 0;
        let near_before = window(&lower, m.start().saturating_sub(70), m.start());
        let near_after = window(&lower, m.end(), m.end() + 45);
        let near_word = CODE_WORDS.iter().any(|w| near_before.contains(w) || near_after.contains(w));
        if near_word {
            score += 4;
        } else if has_letter {
            continue; // letter-and-digit codes only count next to a code word
        }
        let close_before = window(&lower, m.start().saturating_sub(30), m.start());
        if NOT_CODE_WORDS.iter().any(|w| close_before.contains(w)) {
            score -= 5;
        }
        let line_start = combined[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line_end = combined[m.end()..].find('\n').map(|i| m.end() + i).unwrap_or(combined.len());
        let line = combined[line_start..line_end].trim();
        if line == tok {
            score += 3;
        } else if line.len() <= 40 {
            score += 1;
        }
        if subject_lower.contains(&tok.to_ascii_lowercase()) {
            score += 2;
        }
        if digits_only.len() == 6 && !has_letter {
            score += 1;
        }
        if tok.len() == 4 && !has_letter {
            if let Ok(y) = tok.parse::<u32>() {
                if (1900..=2099).contains(&y) {
                    score -= 3;
                }
            }
        }
        out.push((m.start(), m.end(), tok.to_string(), score));
    }
    (combined, out)
}

const CODE_THRESHOLD: i32 = 4;

/// The one-time code in an email, if there is one.
pub fn find_code(subject: &str, text: &str) -> Option<String> {
    let (_, cands) = scored(subject, text);
    let best = cands.into_iter().filter(|c| c.3 >= CODE_THRESHOLD).max_by(|a, b| a.3.cmp(&b.3).then(b.0.cmp(&a.0)))?;
    Some(best.2.chars().filter(|c| c.is_ascii_alphanumeric()).collect())
}

/// The words just before a bare link on its own line act as its label.
fn label_before(text: &str, start: usize) -> &str {
    let w = window(text, start.saturating_sub(60), start);
    match w.rfind('\n') {
        Some(i) => &w[i + 1..],
        None => w,
    }
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&").replace("&#38;", "&").replace("&quot;", "\"").replace("&#x3D;", "=").replace("&#61;", "=")
}

const LINK_WORDS: &[&str] = &[
    "verify", "verification", "confirm", "activate", "activation", "validate", "magic", "login", "log-in", "log in",
    "signin", "sign-in", "sign in", "sign_in", "auth", "token", "otp", "reset", "complete registration", "complete sign",
];
const NOT_LINK_WORDS: &[&str] = &[
    "unsubscribe", "optout", "opt-out", "opt_out", "preferences", "privacy", "terms", "legal", "help", "support", "facebook.com",
    "twitter.com", "x.com/", "instagram.com", "linkedin.com", "youtube.com", "apps.apple.com", "play.google.com", "manage",
];

fn link_score(url: &str, label: &str) -> i32 {
    let u = url.to_ascii_lowercase();
    let l = label.to_ascii_lowercase();
    let mut s = 0;
    if NOT_LINK_WORDS.iter().any(|w| u.contains(w) || l.contains(w)) {
        s -= 6;
    }
    if LINK_WORDS.iter().any(|w| l.contains(w)) {
        s += 5;
    }
    if LINK_WORDS.iter().any(|w| u.contains(w)) {
        s += 4;
    }
    s
}

/// Verification / sign-in links in an email, best first.
pub fn find_links(html: Option<&str>, text: &str) -> Vec<String> {
    let mut found: Vec<(String, i32)> = Vec::new();
    let mut add = |raw: &str, label: &str| {
        let url = decode_entities(raw.trim());
        let Ok(u) = Url::parse(&url) else { return };
        if !matches!(u.scheme(), "http" | "https") {
            return;
        }
        let score = link_score(&url, label);
        if let Some(e) = found.iter_mut().find(|(x, _)| *x == url) {
            e.1 = e.1.max(score);
        } else {
            found.push((url, score));
        }
    };
    if let Some(h) = html {
        for c in anchor_re().captures_iter(h) {
            let label = tag_re().replace_all(&c[2], " ");
            add(&c[1], &label);
        }
    }
    for m in url_re().find_iter(text) {
        add(m.as_str(), label_before(text, m.start()));
    }
    found.retain(|(_, s)| *s >= 4);
    found.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.len().cmp(&a.0.len())));
    found.into_iter().map(|(u, _)| u).collect()
}

/// A link as the model may see it: verification links are hidden, others
/// lose their query and fragment (where tokens usually travel).
fn mask_url(raw: &str, label: &str) -> String {
    let Ok(u) = Url::parse(raw) else { return "[link]".into() };
    let host = u.host_str().unwrap_or("");
    if link_score(raw, label) >= 4 {
        return format!("[verification link hidden: {host}]");
    }
    let path: String = u.path().chars().take(60).collect();
    format!("{}://{host}{path}", u.scheme())
}

/// The email text with codes and link tokens hidden, for the model.
pub fn mask(subject: &str, text: &str) -> String {
    let (_, cands) = scored(subject, text);
    let offset = subject.len() + 1;
    let mut hidden: Vec<(usize, usize)> = cands
        .iter()
        .filter(|c| c.3 >= CODE_THRESHOLD && c.0 >= offset)
        .map(|c| (c.0 - offset, c.1 - offset))
        .collect();
    for m in url_re().find_iter(text) {
        hidden.push((m.start(), m.end()));
    }
    hidden.sort();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (s, e) in hidden {
        if s < at {
            continue;
        }
        out.push_str(&text[at..s]);
        let piece = &text[s..e];
        if piece.starts_with("http") {
            out.push_str(&mask_url(piece, label_before(text, s)));
        } else {
            out.push_str("[code hidden]");
        }
        at = e;
    }
    out.push_str(&text[at..]);
    out
}

/// The subject with any code in it hidden.
pub fn mask_subject(subject: &str) -> String {
    let (_, cands) = scored(subject, "");
    let mut s = subject.to_string();
    for c in cands.iter().filter(|c| c.3 >= CODE_THRESHOLD && c.1 <= subject.len()) {
        s = s.replace(&c.2, "[code hidden]");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_codes_in_real_shaped_emails() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("Your GitHub launch code", "Here is your GitHub launch code: 48213077\n\nIf you did not try to sign in, ignore this.", Some("48213077")),
            ("Verify your email", "Hi,\n\nUse this code to verify your email address:\n\n582 914\n\nThis code expires in 10 minutes.", Some("582914")),
            ("123456 is your Instagram code", "Someone tried to log in. Don't share it.", Some("123456")),
            ("Your OTP", "Dear customer, 739201 is the OTP for your transaction of Rs. 2,499.00 at AMAZON. Valid for 5 mins. Do not share.", Some("739201")),
            ("Order confirmed", "Your order #40211934 for Rs 1299 has shipped. Call 1800 208 9898 for help.", None),
            ("Welcome", "Thanks for joining in 2026! Your account is ready.", None),
            ("Sign in to Example", "Your sign-in code is K7Q2XZ. It expires in 15 minutes.", Some("K7Q2XZ")),
            ("Your verification code", "Your Microsoft account verification code is 4417.\n\nSecurity code: 4417", Some("4417")),
            ("Booking", "Booking reference 884421, total 4,500. Meeting at 10:30 on 12/11/2026.", None),
            ("Confirm", "Click https://example.com/verify?code=991827 to confirm.", None),
        ];
        for (subject, body, want) in cases {
            assert_eq!(find_code(subject, body).as_deref(), *want, "subject {subject:?}");
        }
    }

    #[test]
    fn finds_verification_links_not_unsubscribe() {
        let html = r#"<p>Welcome!</p><a href="https://example.com/unsubscribe?u=1">Unsubscribe</a>
            <a href="https://click.mail.example.com/ls/click?upn=abc&amp;x=1"><span>Verify email address</span></a>
            <a href="https://twitter.com/example">Twitter</a>"#;
        let links = find_links(Some(html), "");
        assert_eq!(links.first().map(String::as_str), Some("https://click.mail.example.com/ls/click?upn=abc&x=1"));
        assert_eq!(links.len(), 1);
        let text_links = find_links(None, "Confirm your account: https://app.example.com/activate/9f8e7d6c\nPrivacy: https://example.com/privacy");
        assert_eq!(text_links, vec!["https://app.example.com/activate/9f8e7d6c".to_string()]);
    }

    #[test]
    fn masks_codes_and_tokens_for_the_model() {
        let text = "Your code is 582914.\nOr click https://app.example.com/verify?token=SECRET123 to sign in.\nSee https://example.com/blog/post?utm=1";
        let m = mask("Verify", text);
        assert!(!m.contains("582914"), "{m}");
        assert!(!m.contains("SECRET123"), "{m}");
        assert!(m.contains("[code hidden]"));
        assert!(m.contains("[verification link hidden: app.example.com]"));
        assert!(m.contains("https://example.com/blog/post") && !m.contains("utm"));
        assert_eq!(mask_subject("123456 is your Instagram code"), "[code hidden] is your Instagram code");
    }
}
