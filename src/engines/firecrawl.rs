//! Firecrawl Local as the browser and stealth rungs of the read ladder.
//!
//! It runs as a separate program: tidegate asks it to render a page in a
//! browser, climbing to its stealth browser when the page is blocked, and
//! takes back the rendered HTML, which goes through tidegate's own cleaning
//! so hidden text is removed the same way on every route.

use std::{path::Path, time::Duration};

use serde_json::Value;
use tokio::process::Command;

pub struct Rendered {
    pub status: Option<u16>,
    pub final_url: Option<String>,
    pub html: String,
    pub engine: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A headless browser that loads no images, fonts or video.
    Headless,
    /// Straight to the stealth browser (a real off-screen window), with no
    /// headless try first: for pages already known to be behind a bot wall.
    Stealth,
}

/// Render a page in one browser. Firecrawl Cloud is always off: nothing
/// leaves the machine.
pub async fn render(
    bin: &Path,
    browser: Option<&Path>,
    url: &str,
    kind: Kind,
    allow_private: bool,
    timeout: Duration,
) -> Result<Rendered, String> {
    let mut cmd = Command::new(bin);
    match kind {
        Kind::Headless => cmd.args(["--browser", "always"]),
        Kind::Stealth => cmd.args(["--stealth", "--browser", "stealth"]),
    };
    // Markdown too: Firecrawl Local's own content check reads it. tidegate
    // converts the raw HTML itself.
    cmd.args(["scrape", url, "--format", "markdown,rawHtml", "--timeout"])
        .arg(timeout.as_millis().to_string());
    if !allow_private {
        cmd.arg("--public-only");
    }
    cmd.env("FIRECRAWL_CLOUD", "off").kill_on_drop(true);
    if let Some(b) = browser {
        cmd.env("FIRECRAWL_CHROME_PATH", b);
    }
    // The stealth rung may wait out a challenge; allow for that on top.
    let out = tokio::time::timeout(timeout + Duration::from_secs(40), cmd.output())
        .await
        .map_err(|_| "Firecrawl Local did not answer in time".to_string())?
        .map_err(|e| format!("could not run Firecrawl Local: {e}"))?;
    let v: Value = serde_json::from_slice(&out.stdout)
        .map_err(|_| format!("Firecrawl Local gave no JSON (exit {})", out.status))?;
    if v.get("success").and_then(Value::as_bool) != Some(true) {
        let err = v.get("error").and_then(Value::as_str).unwrap_or("unknown error");
        return Err(format!("Firecrawl Local: {err}"));
    }
    let data = v.get("data").cloned().unwrap_or(Value::Null);
    let meta = data.get("metadata").cloned().unwrap_or(Value::Null);
    Ok(Rendered {
        status: meta.get("statusCode").and_then(Value::as_u64).map(|s| s as u16),
        final_url: meta.get("url").and_then(Value::as_str).map(str::to_string),
        html: data.get("rawHtml").and_then(Value::as_str).unwrap_or("").to_string(),
        engine: meta.get("engine").and_then(Value::as_str).unwrap_or("browser").to_string(),
    })
}
