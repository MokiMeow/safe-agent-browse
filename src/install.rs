//! `tidegate install`: one command that puts tidegate in place for the
//! person's AI agents.
//!
//! 1. Copies this binary to tidegate's own folder. A running copy (the
//!    browser's bridge, an agent's MCP server) keeps the old file busy on
//!    Windows, so the old file is renamed aside and removed on a later run.
//! 2. Registers the MCP server with each agent found on the machine: Claude
//!    Code (through its own CLI), Codex, Cursor and Gemini CLI (their config
//!    files, backed up first). Every change is listed before it is made.
//!
//! Nothing here needs administrator rights or touches system folders.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::bridge::{data_dir, ensure_private_dir};

/// The agent-browser release tidegate is tested against.
pub const AGENT_BROWSER_VERSION: &str = "0.43.0";

pub fn bin_dir() -> PathBuf {
    data_dir().join("bin")
}

pub fn installed_exe() -> PathBuf {
    bin_dir().join(if cfg!(windows) { "tidegate.exe" } else { "tidegate" })
}

fn home() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

/// Copy this binary into place. Returns the installed path.
pub fn install_binary() -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| format!("could not find this program's path: {e}"))?;
    let target = installed_exe();
    ensure_private_dir(&bin_dir()).map_err(|e| format!("could not create {}: {e}", bin_dir().display()))?;
    // Old copies renamed aside by earlier updates go once nothing runs them.
    if let Ok(rd) = std::fs::read_dir(bin_dir()) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("tidegate.old-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let same = std::fs::canonicalize(&me).ok() == std::fs::canonicalize(&target).ok();
    if same {
        return Ok(target);
    }
    if target.exists() && std::fs::remove_file(&target).is_err() {
        // In use: Windows lets a running program's file be renamed.
        let aside = bin_dir().join(format!("tidegate.old-{}{}", crate::identity::vault::now(), if cfg!(windows) { ".exe" } else { "" }));
        std::fs::rename(&target, &aside).map_err(|e| format!("the installed tidegate is in use and could not be moved aside: {e}"))?;
    }
    std::fs::copy(&me, &target).map_err(|e| format!("could not copy tidegate into place: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
    }
    Ok(target)
}

/// One change to an agent's configuration.
pub struct AgentChange {
    pub agent: &'static str,
    /// What will change, shown to the person before anything is done.
    pub describe: String,
    kind: Kind,
}

enum Kind {
    /// Run a command (Claude Code's own `claude mcp add`).
    Command(Vec<String>),
    /// Write a whole new file contents, keeping a backup of the old one.
    File { path: PathBuf, contents: String },
    /// Already registered with the same command.
    AlreadyDone,
}

impl AgentChange {
    pub fn needed(&self) -> bool {
        !matches!(self.kind, Kind::AlreadyDone)
    }
}

fn json_server(exe: &Path) -> Value {
    json!({ "command": exe.to_string_lossy(), "args": ["mcp"] })
}

/// Add tidegate to a JSON config's `mcpServers`, keeping everything else.
fn merge_json(existing: &str, exe: &Path) -> Result<Option<String>, String> {
    let mut v: Value = if existing.trim().is_empty() { json!({}) } else { serde_json::from_str(existing).map_err(|e| format!("the file is not valid JSON ({e}); not touching it"))? };
    let obj = v.as_object_mut().ok_or("the file is not a JSON object; not touching it")?;
    let servers = obj.entry("mcpServers").or_insert_with(|| json!({}));
    let servers = servers.as_object_mut().ok_or("mcpServers is not an object; not touching it")?;
    if servers.get("tidegate") == Some(&json_server(exe)) {
        return Ok(None);
    }
    servers.insert("tidegate".into(), json_server(exe));
    Ok(Some(serde_json::to_string_pretty(&v).map_err(|e| e.to_string())? + "\n"))
}

/// Add a `[mcp_servers.tidegate]` table to Codex's config.toml, or replace
/// the one that is there, leaving the rest of the file as it is.
fn merge_codex_toml(existing: &str, exe: &Path) -> Option<String> {
    // TOML literal strings ('...') take Windows paths without escaping.
    let block = format!("[mcp_servers.tidegate]\ncommand = '{}'\nargs = [\"mcp\"]\n", exe.to_string_lossy());
    let mut out = String::new();
    let mut skipping = false;
    let mut replaced = false;
    for line in existing.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            skipping = t == "[mcp_servers.tidegate]" || t.starts_with("[mcp_servers.tidegate.");
            if skipping {
                if !replaced {
                    out.push_str(&block);
                    replaced = true;
                }
                continue;
            }
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&block);
    }
    if out.trim() == existing.trim() {
        None
    } else {
        Some(out)
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat", ""] } else { &[""] };
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|d| exts.iter().map(|e| d.join(format!("{name}{e}"))).find(|p| p.is_file()))
}

/// Work out what registering tidegate with each installed agent would change.
pub fn plan_agents(exe: &Path) -> Vec<AgentChange> {
    let mut out = Vec::new();
    // Browser sessions need agent-browser; offer the version tidegate is
    // tested with when npm is there and it is missing.
    if crate::engines::Engines::detect().agent_browser.is_none() {
        if let Some(npm) = find_on_path("npm") {
            out.push(AgentChange {
                agent: "agent-browser",
                describe: format!("run: npm install -g agent-browser@{AGENT_BROWSER_VERSION} (browser sessions)"),
                kind: Kind::Command(vec![npm.to_string_lossy().into_owned(), "install".into(), "-g".into(), format!("agent-browser@{AGENT_BROWSER_VERSION}")]),
            });
        }
    }
    let Some(home) = home() else { return out };

    if let Some(claude) = find_on_path("claude") {
        let current = std::process::Command::new(&claude).args(["mcp", "get", "tidegate"]).output();
        let done = current.map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(&*exe.to_string_lossy())).unwrap_or(false);
        let cmd = vec![claude.to_string_lossy().into_owned(), "mcp".into(), "add".into(), "--scope".into(), "user".into(), "tidegate".into(), "--".into(), exe.to_string_lossy().into_owned(), "mcp".into()];
        out.push(AgentChange {
            agent: "Claude Code",
            describe: if done { "already registered".into() } else { format!("run: claude mcp add --scope user tidegate -- \"{}\" mcp", exe.display()) },
            kind: if done { Kind::AlreadyDone } else { Kind::Command(cmd) },
        });
    }

    let codex_dir = home.join(".codex");
    if codex_dir.is_dir() {
        let path = codex_dir.join("config.toml");
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        match merge_codex_toml(&existing, exe) {
            None => out.push(AgentChange { agent: "Codex", describe: "already registered".into(), kind: Kind::AlreadyDone }),
            Some(contents) => out.push(AgentChange {
                agent: "Codex",
                describe: format!("add [mcp_servers.tidegate] to {} (backup kept)", path.display()),
                kind: Kind::File { path, contents },
            }),
        }
    }

    for (agent, dir, file) in [("Cursor", ".cursor", "mcp.json"), ("Gemini CLI", ".gemini", "settings.json")] {
        let d = home.join(dir);
        if !d.is_dir() {
            continue;
        }
        let path = d.join(file);
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        match merge_json(&existing, exe) {
            Ok(None) => out.push(AgentChange { agent, describe: "already registered".into(), kind: Kind::AlreadyDone }),
            Ok(Some(contents)) => out.push(AgentChange {
                agent,
                describe: format!("add mcpServers.tidegate to {} (backup kept)", path.display()),
                kind: Kind::File { path, contents },
            }),
            Err(e) => out.push(AgentChange { agent, describe: format!("skipped: {} {e}", path.display()), kind: Kind::AlreadyDone }),
        }
    }
    out
}

/// Make one planned change.
pub fn apply(change: &AgentChange) -> Result<(), String> {
    match &change.kind {
        Kind::AlreadyDone => Ok(()),
        Kind::Command(argv) => {
            let s = std::process::Command::new(&argv[0]).args(&argv[1..]).status().map_err(|e| e.to_string())?;
            if s.success() {
                Ok(())
            } else {
                Err(format!("{} exited with {s}", argv[0]))
            }
        }
        Kind::File { path, contents } => {
            if path.exists() {
                let backup = path.with_extension(format!("{}.bak-tidegate", path.extension().and_then(|e| e.to_str()).unwrap_or("")));
                std::fs::copy(path, &backup).map_err(|e| format!("could not back up {}: {e}", path.display()))?;
            }
            let tmp = path.with_extension("tidegate-tmp");
            std::fs::write(&tmp, contents).map_err(|e| format!("could not write {}: {e}", path.display()))?;
            std::fs::rename(&tmp, path).map_err(|e| format!("could not replace {}: {e}", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_merge_keeps_other_servers_and_is_idempotent() {
        let exe = Path::new(r"C:\Users\A B\AppData\Local\tidegate\bin\tidegate.exe");
        let before = r#"{ "theme": "dark", "mcpServers": { "other": { "command": "x" } } }"#;
        let after = merge_json(before, exe).unwrap().unwrap();
        let v: Value = serde_json::from_str(&after).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        assert_eq!(v["mcpServers"]["tidegate"]["args"][0], "mcp");
        assert!(merge_json(&after, exe).unwrap().is_none());
        assert!(merge_json("not json", exe).is_err());
        assert!(merge_json("", exe).unwrap().is_some());
    }

    #[test]
    fn codex_toml_adds_or_replaces_only_its_table() {
        let exe = Path::new(r"C:\Users\A B\tidegate.exe");
        let before = "model = \"x\"\n\n[mcp_servers.other]\ncommand = \"y\"\n";
        let after = merge_codex_toml(before, exe).unwrap();
        assert!(after.starts_with("model = \"x\"\n\n[mcp_servers.other]\ncommand = \"y\"\n"));
        assert!(after.contains("[mcp_servers.tidegate]\ncommand = 'C:\\Users\\A B\\tidegate.exe'\nargs = [\"mcp\"]\n"));
        assert!(merge_codex_toml(&after, exe).is_none());
        let moved = merge_codex_toml(&after, Path::new(r"D:\new\tidegate.exe")).unwrap();
        assert_eq!(moved.matches("[mcp_servers.tidegate]").count(), 1);
        assert!(moved.contains(r"D:\new\tidegate.exe") && moved.contains("[mcp_servers.other]"));
    }
}
