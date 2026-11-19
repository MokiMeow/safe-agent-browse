//! tidegate as an agent-browser credential plugin.
//!
//! When the agent asks to sign in, tidegate checks the page's site against
//! the saved login's site, then writes a one-use grant (a random name, good
//! for 60 seconds) and runs `agent-browser auth login --credential-provider
//! tidegate --item <grant>`. agent-browser starts `tidegate ab-plugin`,
//! which reads the grant, deletes it, and hands the username and password
//! over stdin/stdout. The password never appears in a command line, in
//! agent-browser's output or in anything the model sees.

use std::{io::Read, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use super::vault::{account_site, now, Vault};
use crate::bridge::{data_dir, ensure_private_dir};

const PROTOCOL: &str = "agent-browser.plugin.v1";
const GRANT_SECONDS: u64 = 60;

#[derive(Serialize, Deserialize)]
struct Grant {
    identity: String,
    site: String,
    url: String,
    expires: u64,
}

fn grants_dir() -> PathBuf {
    data_dir().join("grants")
}

fn valid_name(name: &str) -> bool {
    name.len() == 32 && name.chars().all(|c| c.is_ascii_hexdigit())
}

/// Allow one credential read for `identity` on `site`, at `url`.
pub fn grant(identity: &str, site: &str, url: &str) -> Result<String, String> {
    let dir = grants_dir();
    ensure_private_dir(&dir).map_err(|e| e.to_string())?;
    // Clear out grants nobody used.
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let stale = std::fs::read(e.path())
                .ok()
                .and_then(|b| serde_json::from_slice::<Grant>(&b).ok())
                .map(|g| g.expires < now())
                .unwrap_or(true);
            if stale {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let name: String = super::vault::random_bytes::<16>().iter().map(|b| format!("{b:02x}")).collect();
    let g = Grant { identity: identity.into(), site: site.into(), url: url.into(), expires: now() + GRANT_SECONDS };
    std::fs::write(dir.join(&name), serde_json::to_vec(&g).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(name)
}

/// Drop a grant that was not used (the login failed before reading it).
pub fn revoke(name: &str) {
    if valid_name(name) {
        let _ = std::fs::remove_file(grants_dir().join(name));
    }
}

fn take_grant(name: &str) -> Result<Grant, String> {
    if !valid_name(name) {
        return Err("unknown grant".into());
    }
    let path = grants_dir().join(name);
    let bytes = std::fs::read(&path).map_err(|_| "unknown or used grant".to_string())?;
    let _ = std::fs::remove_file(&path);
    let g: Grant = serde_json::from_slice(&bytes).map_err(|_| "bad grant".to_string())?;
    if g.expires < now() {
        return Err("the grant expired".into());
    }
    Ok(g)
}

fn fail(msg: &str) -> Value {
    json!({ "protocol": PROTOCOL, "success": false, "error": msg })
}

/// Answer one plugin request (read from stdin, reply on stdout).
pub fn handle(req: &Value) -> Value {
    if req.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
        return fail("unsupported protocol");
    }
    match req.get("type").and_then(Value::as_str) {
        Some("plugin.manifest") => json!({
            "protocol": PROTOCOL, "success": true,
            "manifest": { "name": "tidegate", "capabilities": ["credential.read"], "description": "Logins from the tidegate vault, one grant per sign-in" }
        }),
        Some("credential.resolve") => {
            let item = req.pointer("/request/itemRef").and_then(Value::as_str).unwrap_or("");
            let g = match take_grant(item) {
                Ok(g) => g,
                Err(e) => return fail(&e),
            };
            // agent-browser passes the URL it will check the page against;
            // it must be on the granted site.
            if let Some(u) = req.pointer("/request/url").and_then(Value::as_str).and_then(|u| Url::parse(u).ok()) {
                if account_site(&u).as_deref() != Some(g.site.as_str()) {
                    return fail("the page is not on the site this login belongs to");
                }
            }
            let vault = match Vault::open_existing() {
                Ok(Some(v)) => v,
                _ => return fail("the vault could not be opened"),
            };
            let Some(login) = vault.get(&g.identity).and_then(|i| i.logins.get(&g.site)) else {
                return fail("no saved login for this site");
            };
            json!({
                "protocol": PROTOCOL, "success": true,
                "credential": { "username": login.username, "password": login.password, "url": g.url }
            })
        }
        _ => fail("unsupported request type"),
    }
}

/// `tidegate ab-plugin`: one request in, one reply out.
pub fn run_stdio() -> i32 {
    let mut input = String::new();
    if std::io::stdin().take(1024 * 1024).read_to_string(&mut input).is_err() {
        println!("{}", fail("could not read the request"));
        return 0;
    }
    let req: Value = serde_json::from_str(&input).unwrap_or(Value::Null);
    println!("{}", handle(&req));
    0
}

/// The plugin registration handed to agent-browser in its environment.
pub fn agent_browser_plugins_env() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    Some(json!([{ "name": "tidegate", "command": exe.to_string_lossy(), "args": ["ab-plugin"], "capabilities": ["credential.read"] }]).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_are_single_use_and_checked() {
        let name = grant("agentX", "example.com", "https://login.example.com/").unwrap();
        // Wrong site: refused, and the grant is gone.
        let r = handle(&json!({ "protocol": PROTOCOL, "type": "credential.resolve", "request": { "itemRef": name, "url": "https://evil.com/" } }));
        assert_eq!(r["success"], false);
        let again = handle(&json!({ "protocol": PROTOCOL, "type": "credential.resolve", "request": { "itemRef": name } }));
        assert_eq!(again["error"], "unknown or used grant");
        // Names that could walk the file system are refused.
        let bad = handle(&json!({ "protocol": PROTOCOL, "type": "credential.resolve", "request": { "itemRef": "../vault.bin" } }));
        assert_eq!(bad["error"], "unknown grant");
        let m = handle(&json!({ "protocol": PROTOCOL, "type": "plugin.manifest" }));
        assert_eq!(m["manifest"]["capabilities"][0], "credential.read");
    }
}
