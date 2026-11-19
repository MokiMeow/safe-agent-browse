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
        let mut cmd = Command::new(&self.bin);
        cmd.arg("--session").arg(session).arg("--json").args(args);
        cmd.env("AGENT_BROWSER_NO_VERSION_CHECK", "1")
            .env("AGENT_BROWSER_IDLE_TIMEOUT_MS", IDLE_TIMEOUT.as_millis().to_string())
            .env("AGENT_BROWSER_MAX_OUTPUT", self.max_output.to_string())
            .env("AGENT_BROWSER_DOWNLOAD_PATH", quarantine_dir())
            .kill_on_drop(true);
        if let Some(b) = &self.browser {
            cmd.env("AGENT_BROWSER_EXECUTABLE_PATH", b);
        }
        let out = tokio::time::timeout(COMMAND_TIMEOUT, cmd.output())
            .await
            .map_err(|_| AbError("the browser did not answer in time".into()))?
            .map_err(|e| AbError(format!("could not run agent-browser: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        // The JSON reply is the last non-empty line.
        let line = text.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
        let v: Value = serde_json::from_str(line).map_err(|_| {
            let err = String::from_utf8_lossy(&out.stderr);
            AbError(format!("agent-browser gave no JSON reply: {}", err.trim().chars().take(300).collect::<String>()))
        })?;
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
