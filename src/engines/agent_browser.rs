//! agent-browser (vercel-labs, Apache-2.0) for interactive sessions.
//!
//! Each command runs the agent-browser CLI with `--json`; it forwards to a
//! background daemon that keeps the browser open between commands. tidegate
//! names the sessions, picks the browser, limits output, turns off the
//! version check's network call, sends downloads to a quarantine folder and
//! has the daemon close itself when idle.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::Value;
use tokio::process::Command;

/// Close an idle session's browser after this long, to give memory back.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone)]
pub struct AgentBrowser {
    bin: PathBuf,
    browser: Option<PathBuf>,
    max_output: usize,
}

#[derive(Debug)]
pub struct AbError(pub String);

impl std::fmt::Display for AbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const STEALTH_ARGS: &[&str] = &["--window-position=-32000,-32000", "--window-size=1366,900", "--disable-blink-features=AutomationControlled"];

/// Session names ending in `-stealth` run headed and off screen.
pub fn is_stealth_session(name: &str) -> bool {
    name.ends_with("-stealth")
}

pub fn quarantine_dir() -> PathBuf {
    std::env::temp_dir().join("tidegate-downloads")
}

impl AgentBrowser {
    pub fn new(bin: PathBuf, browser: Option<PathBuf>, max_output: usize) -> Self {
        Self { bin, browser, max_output }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// Run one command in a session and return its `data`.
    pub async fn run(&self, session: &str, args: &[&str]) -> Result<Value, AbError> {
        self.run_with_input(session, args, None).await
    }

    /// Run commands whose arguments include a secret: they go to
    /// `agent-browser batch` over stdin, never on a command line, and the
    /// reply leaves the commands out. The secret is scrubbed from errors.
    pub async fn run_secret(&self, session: &str, steps: &[Vec<String>], secret: &str) -> Result<Value, AbError> {
        let input = serde_json::to_string(steps).map_err(|e| AbError(e.to_string()))?;
        self.run_with_input(session, &["batch", "--bail", "--json", "--omit-command"], Some(input))
            .await
            .map_err(|e| AbError(if secret.is_empty() { e.0 } else { e.0.replace(secret, "[hidden]") }))
    }

    async fn run_with_input(&self, session: &str, args: &[&str], input: Option<String>) -> Result<Value, AbError> {
        use tokio::io::AsyncWriteExt;
        let mut cmd = Command::new(&self.bin);
        cmd.arg("--session").arg(session).arg("--json").args(args);
        if let Some(p) = crate::identity::plugin::agent_browser_plugins_env() {
            cmd.env("AGENT_BROWSER_PLUGINS", p);
        }
        cmd.stdin(if input.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        cmd.env("AGENT_BROWSER_NO_VERSION_CHECK", "1")
            .env("AGENT_BROWSER_IDLE_TIMEOUT_MS", IDLE_TIMEOUT.as_millis().to_string())
            .env("AGENT_BROWSER_MAX_OUTPUT", self.max_output.to_string())
            .env("AGENT_BROWSER_DOWNLOAD_PATH", quarantine_dir())
            .kill_on_drop(true);
        if let Some(b) = &self.browser {
            cmd.env("AGENT_BROWSER_EXECUTABLE_PATH", b);
        }
        // Browser launch arguments: all traffic through tidegate's guard
        // proxy, and for a stealth session a real (headed) window kept off
        // screen without the automation flag, as the read ladder's stealth rung.
        let mut launch: Vec<String> = crate::guard_proxy::current().map(crate::guard_proxy::browser_args).unwrap_or_default();
        if is_stealth_session(session) {
            cmd.env("AGENT_BROWSER_HEADED", "1");
            launch.extend(STEALTH_ARGS.iter().map(|s| s.to_string()));
        }
        if !launch.is_empty() {
            cmd.env("AGENT_BROWSER_ARGS", launch.join("\n"));
        }
        let mut child = cmd.spawn().map_err(|e| AbError(format!("could not run agent-browser: {e}")))?;
        if let Some(input) = input {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.as_bytes()).await;
                drop(stdin);
            }
        }
        let out = tokio::time::timeout(COMMAND_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| AbError("the browser did not answer in time".into()))?
            .map_err(|e| AbError(format!("could not run agent-browser: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        // The JSON reply is the last JSON line (an object, or an array for batch).
        let line = text.lines().rev().find(|l| l.trim_start().starts_with('{') || l.trim_start().starts_with('[')).unwrap_or("");
        let v: Value = serde_json::from_str(line).map_err(|_| {
            let err = String::from_utf8_lossy(&out.stderr);
            AbError(format!("agent-browser gave no JSON reply: {}", err.trim().chars().take(300).collect::<String>()))
        })?;
        if let Value::Array(items) = &v {
            // batch: every step must have succeeded.
            for (i, it) in items.iter().enumerate() {
                if it.get("success").and_then(Value::as_bool) != Some(true) {
                    let e = it.get("error").and_then(Value::as_str).unwrap_or("the step failed");
                    return Err(AbError(format!("step {}: {e}", i + 1)));
                }
            }
            return Ok(v);
        }
        if v.get("success").and_then(Value::as_bool) == Some(true) {
            Ok(v.get("data").cloned().unwrap_or(Value::Null))
        } else {
            Err(AbError(v.get("error").and_then(Value::as_str).unwrap_or("the command failed").to_string()))
        }
    }

    pub async fn close(&self, session: &str) {
        let _ = self.run(session, &["close"]).await;
    }
}
