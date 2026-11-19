//! Installs the pieces that connect tidegate to the person's own browser:
//! the extension's files and the native-messaging host registration.
//!
//! Nothing here needs administrator rights. On Windows the registration is a
//! per-user registry value under HKCU; on macOS and Linux it is a JSON file
//! in the browser's per-user NativeMessagingHosts folder.

use std::path::{Path, PathBuf};

use serde_json::json;

use crate::bridge::{data_dir, ensure_private_dir, EXTENSION_ID, HOST_NAME};

const FILES: &[(&str, &str)] = &[
    ("manifest.json", include_str!("../extension/manifest.json")),
    ("background.js", include_str!("../extension/background.js")),
    ("approve.html", include_str!("../extension/approve.html")),
    ("approve.js", include_str!("../extension/approve.js")),
];

#[derive(Clone, Copy, Debug)]
pub enum Browser {
    Brave,
    Edge,
    Chrome,
    Chromium,
}

impl Browser {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "brave" => Some(Self::Brave),
            "edge" => Some(Self::Edge),
            "chrome" => Some(Self::Chrome),
            "chromium" => Some(Self::Chromium),
            _ => None,
        }
    }

    fn extensions_page(self) -> &'static str {
        match self {
            Self::Brave => "brave://extensions",
            Self::Edge => "edge://extensions",
            _ => "chrome://extensions",
        }
    }

    /// Brave 158 looks hosts up under Chrome's key and older Brave under its
    /// own, so Brave gets both.
    #[cfg(windows)]
    fn registry_keys(self) -> Vec<&'static str> {
        match self {
            Self::Brave => vec![self.registry_key(), r"HKCU\Software\Google\Chrome\NativeMessagingHosts"],
            other => vec![other.registry_key()],
        }
    }

    #[cfg(windows)]
    fn registry_key(self) -> &'static str {
        match self {
            Self::Brave => r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            Self::Edge => r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts",
            Self::Chrome => r"HKCU\Software\Google\Chrome\NativeMessagingHosts",
            Self::Chromium => r"HKCU\Software\Chromium\NativeMessagingHosts",
        }
    }

    #[cfg(not(windows))]
    fn hosts_dir(self) -> Option<PathBuf> {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        let rel = if cfg!(target_os = "macos") {
            match self {
                Self::Brave => "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                Self::Edge => "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
                Self::Chrome => "Library/Application Support/Google/Chrome/NativeMessagingHosts",
                Self::Chromium => "Library/Application Support/Chromium/NativeMessagingHosts",
            }
        } else {
            match self {
                Self::Brave => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                Self::Edge => ".config/microsoft-edge/NativeMessagingHosts",
                Self::Chrome => ".config/google-chrome/NativeMessagingHosts",
                Self::Chromium => ".config/chromium/NativeMessagingHosts",
            }
        };
        Some(home.join(rel))
    }
}

pub fn extension_dir() -> PathBuf {
    data_dir().join("extension")
}

fn host_manifest(exe: &Path) -> String {
    serde_json::to_string_pretty(&json!({
        "name": HOST_NAME,
        "description": "tidegate: connects your browser to your local AI agent",
        "path": exe.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{EXTENSION_ID}/")]
    }))
    .unwrap_or_default()
}

/// Write the extension and register the host for one browser. Returns the
/// lines to show the person.
pub fn install(browser: Browser) -> Result<Vec<String>, String> {
    // The browser starts the host by path: point it at the installed copy
    // when there is one, so moving or rebuilding a dev binary breaks nothing.
    let installed = crate::install::installed_exe();
    let exe = if installed.is_file() { installed } else { std::env::current_exe().map_err(|e| format!("could not find this program's path: {e}"))? };
    let dir = extension_dir();
    ensure_private_dir(&dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    for (name, body) in FILES {
        std::fs::write(dir.join(name), body).map_err(|e| format!("could not write {name}: {e}"))?;
    }
    let manifest_path = data_dir().join(format!("{HOST_NAME}.json"));
    std::fs::write(&manifest_path, host_manifest(&exe)).map_err(|e| format!("could not write the host manifest: {e}"))?;

    #[cfg(windows)]
    for base in browser.registry_keys() {
        let key = format!(r"{base}\{HOST_NAME}");
        let status = std::process::Command::new("reg")
            .args(["add", &key, "/ve", "/t", "REG_SZ", "/d"])
            .arg(&manifest_path)
            .arg("/f")
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("could not run reg.exe: {e}"))?;
        if !status.success() {
            return Err(format!("reg.exe could not write {key}"));
        }
    }
    #[cfg(not(windows))]
    {
        let hosts = browser.hosts_dir().ok_or("HOME is not set")?;
        std::fs::create_dir_all(&hosts).map_err(|e| format!("could not create {}: {e}", hosts.display()))?;
        std::fs::copy(&manifest_path, hosts.join(format!("{HOST_NAME}.json"))).map_err(|e| format!("could not register the host: {e}"))?;
    }

    Ok(vec![
        format!("Extension files: {}", dir.display()),
        format!("Native host registered for {browser:?} (extension id {EXTENSION_ID})."),
        String::new(),
        "One step left, in your browser:".into(),
        format!("  1. Open {}", browser.extensions_page()),
        "  2. Turn on Developer mode".into(),
        format!("  3. Click 'Load unpacked' and choose {}", dir.display()),
        "Then run `tidegate extension status` to check the connection.".into(),
    ])
}

/// Remove the registration (the extension itself is removed in the browser).
pub fn uninstall(browser: Browser) -> Result<(), String> {
    #[cfg(windows)]
    for base in browser.registry_keys() {
        let key = format!(r"{base}\{HOST_NAME}");
        let _ = std::process::Command::new("reg").args(["delete", &key, "/f"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    #[cfg(not(windows))]
    {
        if let Some(h) = browser.hosts_dir() {
            let _ = std::fs::remove_file(h.join(format!("{HOST_NAME}.json")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_pins_the_extension() {
        let m: serde_json::Value = serde_json::from_str(&host_manifest(Path::new("C:/x/tidegate.exe"))).unwrap();
        assert_eq!(m["name"], HOST_NAME);
        assert_eq!(m["allowed_origins"][0], format!("chrome-extension://{EXTENSION_ID}/"));
        assert_eq!(m["type"], "stdio");
    }

    #[test]
    fn extension_manifest_has_fixed_key_and_no_extra_permissions() {
        let m: serde_json::Value = serde_json::from_str(FILES[0].1).unwrap();
        assert!(m["key"].as_str().unwrap().len() > 300);
        let perms: Vec<&str> = m["permissions"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
        for p in &perms {
            assert!(["nativeMessaging", "tabs", "tabGroups", "scripting", "storage"].contains(p), "unexpected permission {p}");
        }
        assert!(!perms.contains(&"debugger") && !perms.contains(&"cookies"));
    }
}
