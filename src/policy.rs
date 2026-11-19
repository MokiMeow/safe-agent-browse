//! Rules decided by code, not by the model: which sites the agent may use in
//! the person's own browser, and a log of everything it did there.
//!
//! A site is allowed only after the person approved it (once, or always).
//! Every action is appended to a local log whose entries are chained by
//! hash, so a removed or edited entry is detectable.

use std::{
    collections::HashMap,
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::bridge::{data_dir, ensure_private_dir};

/// The site key for a URL: its host without a leading "www.".
pub fn site_of(url: &Url) -> Option<String> {
    let h = url.host_str()?.to_ascii_lowercase();
    Some(h.strip_prefix("www.").unwrap_or(&h).to_string())
}

#[derive(Default, Serialize, Deserialize)]
struct Store {
    /// Sites the person allowed for good.
    always: Vec<String>,
}

#[derive(Default)]
pub struct Sites {
    store: Store,
    /// Sites allowed for this run only ("Allow once").
    once: HashMap<String, ()>,
}

fn sites_path() -> PathBuf {
    data_dir().join("sites.json")
}

impl Sites {
    pub fn load() -> Self {
        let store = std::fs::read(sites_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Self { store, once: HashMap::new() }
    }

    pub fn allowed(&self, site: &str) -> bool {
        self.once.contains_key(site) || self.store.always.iter().any(|s| s == site)
    }

    pub fn allow(&mut self, site: &str, always: bool) {
        if always {
            if !self.store.always.iter().any(|s| s == site) {
                self.store.always.push(site.to_string());
                self.store.always.sort();
                let _ = ensure_private_dir(&data_dir());
                let _ = std::fs::write(sites_path(), serde_json::to_vec_pretty(&self.store).unwrap_or_default());
            }
        } else {
            self.once.insert(site.to_string(), ());
        }
    }
}

/// Append-only action log, each line carrying the hash of the line before.
pub struct ActionLog {
    path: PathBuf,
    last: String,
}

impl ActionLog {
    pub fn open() -> Self {
        let path = data_dir().join("actions.log");
        let last = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.lines().last().and_then(|l| serde_json::from_str::<Value>(l).ok()))
            .and_then(|v| v.get("hash").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| "0".repeat(64));
        Self { path, last }
    }

    pub fn record(&mut self, entry: Value) {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let body = json!({ "at": at, "prev": self.last, "entry": entry });
        let hash = hex(&Sha256::digest(serde_json::to_vec(&body).unwrap_or_default()));
        let mut line = body;
        line["hash"] = json!(hash);
        let _ = ensure_private_dir(&data_dir());
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{line}");
        }
        self.last = hash;
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Check a log's chain: every line's hash matches its content and the next
/// line's `prev`. Returns the number of entries, or the first bad line.
pub fn verify_log(text: &str) -> Result<usize, usize> {
    let mut prev = "0".repeat(64);
    for (i, line) in text.lines().enumerate() {
        let mut v: Value = serde_json::from_str(line).map_err(|_| i + 1)?;
        let hash = v.get("hash").and_then(Value::as_str).map(str::to_string).ok_or(i + 1)?;
        v.as_object_mut().ok_or(i + 1)?.remove("hash");
        if v.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(i + 1);
        }
        if hex(&Sha256::digest(serde_json::to_vec(&v).unwrap_or_default())) != hash {
            return Err(i + 1);
        }
        prev = hash;
    }
    Ok(text.lines().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_keys() {
        assert_eq!(site_of(&Url::parse("https://www.github.com/x").unwrap()).as_deref(), Some("github.com"));
        assert_eq!(site_of(&Url::parse("https://mail.google.com/").unwrap()).as_deref(), Some("mail.google.com"));
    }

    #[test]
    fn log_chain_detects_edits() {
        let dir = std::env::temp_dir().join(format!("tg-log-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut log = ActionLog { path: dir.join("a.log"), last: "0".repeat(64) };
        log.record(json!({ "action": "open", "site": "a.com" }));
        log.record(json!({ "action": "click", "site": "a.com" }));
        let text = std::fs::read_to_string(dir.join("a.log")).unwrap();
        assert_eq!(verify_log(&text), Ok(2));
        let tampered = text.replacen("click", "view", 1);
        assert_eq!(verify_log(&tampered), Err(2));
        let _ = std::fs::remove_dir_all(dir);
    }
}
