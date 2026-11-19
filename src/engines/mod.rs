//! The programs tidegate drives: a Chromium-family browser, Firecrawl Local
//! (scrape ladder with stealth) and agent-browser (interactive sessions).
//! Each is optional; `tidegate doctor` reports what was found.

pub mod agent_browser;
pub mod firecrawl;

use std::path::{Path, PathBuf};

use serde::Serialize;

/// Find an executable: an explicit setting first, then PATH, then known
/// install locations.
pub fn find_program(env_var: &str, names: &[&str], extra: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(env_var).map(PathBuf::from) {
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for n in names {
                for candidate in with_exe(&dir.join(n)) {
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    extra.iter().find(|p| p.is_file()).cloned()
}

fn with_exe(p: &Path) -> Vec<PathBuf> {
    if cfg!(windows) && p.extension().is_none() {
        vec![p.with_extension("exe"), p.with_extension("cmd"), p.to_path_buf()]
    } else {
        vec![p.to_path_buf()]
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from)
}

/// The Chromium-family browser tidegate's engines launch. Never the
/// person's own profile: engines always use their own profile directories.
/// `TIDEGATE_BROWSER` picks one explicitly.
pub fn find_browser() -> Option<PathBuf> {
    let mut known: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        for base in ["C:\\Program Files (x86)", "C:\\Program Files"] {
            known.push(PathBuf::from(format!("{base}\\Microsoft\\Edge\\Application\\msedge.exe")));
        }
        for base in ["C:\\Program Files", "C:\\Program Files (x86)"] {
            known.push(PathBuf::from(format!("{base}\\Google\\Chrome\\Application\\chrome.exe")));
            known.push(PathBuf::from(format!("{base}\\BraveSoftware\\Brave-Browser\\Application\\brave.exe")));
        }
    } else if cfg!(target_os = "macos") {
        for app in ["Microsoft Edge", "Google Chrome", "Brave Browser", "Chromium"] {
            known.push(PathBuf::from(format!("/Applications/{app}.app/Contents/MacOS/{app}")));
        }
    } else {
        for p in [
            "/usr/bin/microsoft-edge",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/brave-browser",
            "/snap/bin/chromium",
        ] {
            known.push(PathBuf::from(p));
        }
    }
    find_program("TIDEGATE_BROWSER", &[], &known)
}

#[derive(Clone, Debug, Serialize)]
pub struct Engines {
    pub browser: Option<PathBuf>,
    pub firecrawl: Option<PathBuf>,
    pub agent_browser: Option<PathBuf>,
}

impl Engines {
    pub fn detect() -> Self {
        let h = home();
        let cargo_bin = |n: &str| h.as_ref().map(|h| h.join(".cargo").join("bin").join(n)).into_iter().collect::<Vec<_>>();
        let fc_name = if cfg!(windows) { "firecrawl-local.exe" } else { "firecrawl-local" };
        let firecrawl = find_program("TIDEGATE_FIRECRAWL", &["firecrawl-local"], &cargo_bin(fc_name));
        let own = crate::bridge::data_dir().join("engines").join(if cfg!(windows) { "agent-browser.exe" } else { "agent-browser" });
        let agent_browser = find_program("TIDEGATE_AGENT_BROWSER", &["agent-browser"], &[own]).map(|p| native_agent_browser(&p).unwrap_or(p));
        Self { browser: find_browser(), firecrawl, agent_browser }
    }
}

/// npm installs agent-browser as a script shim that starts Node, which then
/// runs the native binary. Calling the native binary directly saves a Node
/// start on every browser action.
fn native_agent_browser(found: &Path) -> Option<PathBuf> {
    let ext = found.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if ext == "exe" || (!cfg!(windows) && !found.to_string_lossy().contains("node_modules") && std::fs::read(found).map(|b| !b.starts_with(b"#!")).unwrap_or(false)) {
        return None;
    }
    let plat = if cfg!(windows) {
        "cli-win32-x64-msvc"
    } else if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") { "cli-darwin-arm64" } else { "cli-darwin-x64" }
    } else if cfg!(target_arch = "aarch64") {
        "cli-linux-arm64-gnu"
    } else {
        "cli-linux-x64-gnu"
    };
    let exe = if cfg!(windows) { "agent-browser.exe" } else { "agent-browser" };
    let real = std::fs::canonicalize(found).unwrap_or_else(|_| found.to_path_buf());
    let real = PathBuf::from(real.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let dir = real.parent()?;
    // Global npm (shim next to node_modules), Unix global (bin/../lib),
    // a project's node_modules/.bin, and a package's own bin folder.
    let mut roots = vec![dir.join("node_modules"), dir.join("..").join("lib").join("node_modules")];
    if let Some(up) = dir.parent() {
        roots.push(up.to_path_buf());
        roots.push(up.join("node_modules"));
        if let Some(up2) = up.parent() {
            roots.push(up2.to_path_buf());
        }
    }
    for r in roots {
        for c in [r.join("@agent-browser").join(plat).join("bin").join(exe), r.join("agent-browser").join("node_modules").join("@agent-browser").join(plat).join("bin").join(exe)] {
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}
