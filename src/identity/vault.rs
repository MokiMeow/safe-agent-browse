//! The identity vault: the agent's own mailboxes, the logins it created and
//! its one-time-code secrets, encrypted on disk.
//!
//! The file is XChaCha20-Poly1305 encrypted with a random 256-bit key. On
//! Windows the key is sealed with DPAPI, so only this Windows user on this
//! machine can open it. Elsewhere the key file is kept private to the user
//! (mode 0600), and on Linux it goes to the desktop keyring when
//! `secret-tool` is available.
//!
//! Nothing here implements Debug: a secret must not end up in a log or an
//! error message by accident.

use std::{collections::BTreeMap, path::PathBuf};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::bridge::{data_dir, ensure_private_dir};

const MAGIC: &[u8; 4] = b"TGV1";
const AAD: &[u8] = b"tidegate-vault-v1";

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct VaultData {
    pub identities: Vec<Identity>,
    /// The agent's Personal Agent Protocol client: its signing key and,
    /// per Company, the User ID and refresh token.
    #[serde(default)]
    pub pap: Option<crate::pap::ClientRecord>,
    /// The Web Bot Auth signing key, when the person made one.
    #[serde(default)]
    pub botauth: Option<crate::botauth::BotAuthRecord>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Identity {
    pub id: String,
    pub label: String,
    pub email: String,
    pub created: u64,
    pub mailbox: Mailbox,
    /// Logins the agent made with this identity, by account site.
    #[serde(default)]
    pub logins: BTreeMap<String, Login>,
    /// Authenticator secrets, by account site.
    #[serde(default)]
    pub totp: BTreeMap<String, String>,
    /// Messages whose code or link was already used, so it is not used twice.
    #[serde(default)]
    pub used: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Mailbox {
    /// A throwaway inbox on a mail.tm-compatible service.
    Mailtm { base: String, account_id: String, password: String },
    /// A mailbox the person set up for the agent (Gmail with an app
    /// password, Outlook, Zoho, anything with IMAP).
    Imap { host: String, port: u16, username: String, password: String },
}

impl Mailbox {
    pub fn kind(&self) -> &'static str {
        match self {
            Mailbox::Mailtm { .. } => "throwaway",
            Mailbox::Imap { .. } => "imap",
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Login {
    pub username: String,
    pub password: String,
    /// Where the account was made (scheme://host[:port]).
    pub origin: String,
    pub created: u64,
}

/// The account site of a URL: its registrable domain (example.co.in for
/// login.example.co.in), so a login works across the site's own subdomains
/// and never on another site. IP addresses and single-label hosts are used
/// as they are.
pub fn account_site(url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') || host.starts_with('[') {
        return Some(host);
    }
    match psl::domain_str(&host) {
        Some(d) => Some(d.to_string()),
        None => Some(host),
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the system random source failed");
    b
}

/// A random index below `n` without modulo bias.
fn random_below(n: usize) -> usize {
    let limit = u32::MAX - (u32::MAX % n as u32);
    loop {
        let v = u32::from_le_bytes(random_bytes::<4>());
        if v < limit {
            return (v % n as u32) as usize;
        }
    }
}

/// A strong password most sign-up forms accept: 20 characters with lower and
/// upper case, digits and a symbol.
pub fn new_password() -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!@#%^*-_+=";
    let all: Vec<u8> = [LOWER, UPPER, DIGIT, SYMBOL].concat();
    let mut chars: Vec<u8> = vec![
        LOWER[random_below(LOWER.len())],
        UPPER[random_below(UPPER.len())],
        DIGIT[random_below(DIGIT.len())],
        SYMBOL[random_below(SYMBOL.len())],
    ];
    while chars.len() < 20 {
        chars.push(all[random_below(all.len())]);
    }
    for i in (1..chars.len()).rev() {
        chars.swap(i, random_below(i + 1));
    }
    String::from_utf8(chars).unwrap_or_default()
}

/// A random mailbox name: lowercase letters and digits.
pub fn random_local_part(len: usize) -> String {
    const SET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut s = String::new();
    s.push((b'a' + random_below(26) as u8) as char);
    while s.len() < len {
        s.push(SET[random_below(SET.len())] as char);
    }
    s
}

pub struct Vault {
    path: PathBuf,
    key: [u8; 32],
    pub data: VaultData,
}

pub fn vault_path() -> PathBuf {
    data_dir().join("vault.bin")
}

fn key_path() -> PathBuf {
    data_dir().join("vault.key")
}

impl Vault {
    /// Open the vault, creating an empty one (and its key) the first time.
    pub fn open() -> Result<Self, String> {
        Self::open_at(vault_path(), true)
    }

    /// Open without creating anything; None when there is no vault yet.
    pub fn open_existing() -> Result<Option<Self>, String> {
        if !vault_path().exists() {
            return Ok(None);
        }
        Self::open_at(vault_path(), false).map(Some)
    }

    fn open_at(path: PathBuf, create: bool) -> Result<Self, String> {
        ensure_private_dir(&data_dir()).map_err(|e| format!("could not create the data folder: {e}"))?;
        let key = match keystore::load()? {
            Some(k) => k,
            None if create && !path.exists() => {
                let k = random_bytes::<32>();
                keystore::store(&k)?;
                k
            }
            None => return Err("the vault key is missing, so the vault cannot be opened".into()),
        };
        let data = match std::fs::read(&path) {
            Ok(bytes) => decrypt(&key, &bytes)?,
            Err(_) => VaultData::default(),
        };
        Ok(Self { path, key, data })
    }

    pub fn save(&self) -> Result<(), String> {
        let bytes = encrypt(&self.key, &self.data)?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, bytes).map_err(|e| format!("could not write the vault: {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("could not replace the vault: {e}"))
    }

    pub fn get(&self, id: &str) -> Option<&Identity> {
        self.data.identities.iter().find(|i| i.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Identity> {
        self.data.identities.iter_mut().find(|i| i.id == id)
    }

    pub fn new_id(&self) -> String {
        let n = self.data.identities.len() + 1;
        let mut id = format!("agent{n}");
        let mut k = n;
        while self.get(&id).is_some() {
            k += 1;
            id = format!("agent{k}");
        }
        id
    }
}

fn encrypt(key: &[u8; 32], data: &VaultData) -> Result<Vec<u8>, String> {
    let plain = serde_json::to_vec(data).map_err(|e| e.to_string())?;
    let nonce = random_bytes::<24>();
    let cipher = XChaCha20Poly1305::new(key.into());
    let sealed = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: AAD })
        .map_err(|_| "could not encrypt the vault".to_string())?;
    let mut out = Vec::with_capacity(4 + 24 + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn decrypt(key: &[u8; 32], bytes: &[u8]) -> Result<VaultData, String> {
    if bytes.len() < 4 + 24 + 16 || &bytes[..4] != MAGIC {
        return Err("the vault file is not a tidegate vault".into());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(XNonce::from_slice(&bytes[4..28]), Payload { msg: &bytes[28..], aad: AAD })
        .map_err(|_| "the vault could not be decrypted: wrong key or the file was changed".to_string())?;
    serde_json::from_slice(&plain).map_err(|e| format!("the vault contents are damaged: {e}"))
}

/// Where the vault key lives.
pub fn key_protection() -> &'static str {
    if cfg!(windows) {
        "sealed with Windows DPAPI (this user on this machine)"
    } else if cfg!(target_os = "linux") && keystore::secret_tool_available() {
        "in the desktop keyring (secret-tool)"
    } else {
        "in a key file readable only by you (0600)"
    }
}

mod keystore {
    use super::key_path;

    pub fn load() -> Result<Option<[u8; 32]>, String> {
        #[cfg(target_os = "linux")]
        if secret_tool_available() {
            if let Some(k) = secret_tool_load() {
                return Ok(Some(k));
            }
        }
        let Ok(raw) = std::fs::read(key_path()) else { return Ok(None) };
        let key = unseal(&raw)?;
        <[u8; 32]>::try_from(key.as_slice()).map(Some).map_err(|_| "the vault key has the wrong length".to_string())
    }

    pub fn store(key: &[u8; 32]) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        if secret_tool_available() && secret_tool_store(key) {
            return Ok(());
        }
        let sealed = seal(key)?;
        let path = key_path();
        std::fs::write(&path, sealed).map_err(|e| format!("could not write the vault key: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn secret_tool_available() -> bool {
        #[cfg(target_os = "linux")]
        {
            std::process::Command::new("secret-tool")
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
                && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    #[cfg(target_os = "linux")]
    fn secret_tool_load() -> Option<[u8; 32]> {
        let out = std::process::Command::new("secret-tool").args(["lookup", "service", "tidegate", "key", "vault"]).output().ok()?;
        let text = String::from_utf8(out.stdout).ok()?;
        let bytes = hex_decode(text.trim())?;
        <[u8; 32]>::try_from(bytes.as_slice()).ok()
    }

    #[cfg(target_os = "linux")]
    fn secret_tool_store(key: &[u8; 32]) -> bool {
        use std::io::Write;
        let Ok(mut child) = std::process::Command::new("secret-tool")
            .args(["store", "--label=tidegate vault key", "service", "tidegate", "key", "vault"])
            .stdin(std::process::Stdio::piped())
            .spawn()
        else {
            return false;
        };
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let ok = child.stdin.take().map(|mut s| s.write_all(hex.as_bytes()).is_ok()).unwrap_or(false);
        ok && child.wait().map(|s| s.success()).unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
    }

    #[cfg(windows)]
    fn seal(key: &[u8]) -> Result<Vec<u8>, String> {
        dpapi::protect(key)
    }
    #[cfg(windows)]
    fn unseal(raw: &[u8]) -> Result<Vec<u8>, String> {
        dpapi::unprotect(raw)
    }

    #[cfg(not(windows))]
    fn seal(key: &[u8]) -> Result<Vec<u8>, String> {
        Ok(key.to_vec())
    }
    #[cfg(not(windows))]
    fn unseal(raw: &[u8]) -> Result<Vec<u8>, String> {
        Ok(raw.to_vec())
    }

    #[cfg(windows)]
    mod dpapi {
        use std::ffi::c_void;

        #[repr(C)]
        struct Blob {
            len: u32,
            data: *mut u8,
        }

        #[link(name = "crypt32")]
        extern "system" {
            fn CryptProtectData(input: *const Blob, description: *const u16, entropy: *const Blob, reserved: *mut c_void, prompt: *mut c_void, flags: u32, output: *mut Blob) -> i32;
            fn CryptUnprotectData(input: *const Blob, description: *mut *mut u16, entropy: *const Blob, reserved: *mut c_void, prompt: *mut c_void, flags: u32, output: *mut Blob) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn LocalFree(mem: *mut c_void) -> *mut c_void;
        }

        const UI_FORBIDDEN: u32 = 0x1;
        const ENTROPY: &[u8] = b"tidegate vault key";

        fn take(out: Blob) -> Vec<u8> {
            // SAFETY: the system returned `len` bytes at `data`, which we copy
            // and then free with LocalFree as the API requires.
            unsafe {
                let v = std::slice::from_raw_parts(out.data, out.len as usize).to_vec();
                LocalFree(out.data as *mut c_void);
                v
            }
        }

        pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
            let input = Blob { len: plain.len() as u32, data: plain.as_ptr() as *mut u8 };
            let entropy = Blob { len: ENTROPY.len() as u32, data: ENTROPY.as_ptr() as *mut u8 };
            let mut out = Blob { len: 0, data: std::ptr::null_mut() };
            // SAFETY: valid input blobs that outlive the call; the output is
            // owned by us afterwards.
            let ok = unsafe { CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null_mut(), std::ptr::null_mut(), UI_FORBIDDEN, &mut out) };
            if ok == 0 {
                return Err("Windows could not seal the vault key (DPAPI)".into());
            }
            Ok(take(out))
        }

        pub fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
            let input = Blob { len: sealed.len() as u32, data: sealed.as_ptr() as *mut u8 };
            let entropy = Blob { len: ENTROPY.len() as u32, data: ENTROPY.as_ptr() as *mut u8 };
            let mut out = Blob { len: 0, data: std::ptr::null_mut() };
            // SAFETY: as above.
            let ok = unsafe { CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null_mut(), std::ptr::null_mut(), UI_FORBIDDEN, &mut out) };
            if ok == 0 {
                return Err("Windows could not open the vault key: it belongs to another user or machine".into());
            }
            Ok(take(out))
        }
    }

    #[cfg(all(test, windows))]
    mod tests {
        #[test]
        fn dpapi_round_trip() {
            let sealed = super::seal(b"0123456789abcdef0123456789abcdef").unwrap();
            assert_ne!(&sealed[..], b"0123456789abcdef0123456789abcdef");
            assert_eq!(super::unseal(&sealed).unwrap(), b"0123456789abcdef0123456789abcdef");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_round_trip_and_tamper() {
        let key = random_bytes::<32>();
        let mut data = VaultData::default();
        data.identities.push(Identity {
            id: "agent1".into(),
            label: "test".into(),
            email: "x@y.z".into(),
            created: 1,
            mailbox: Mailbox::Mailtm { base: "https://api.mail.tm".into(), account_id: "a".into(), password: "secret-pw".into() },
            logins: BTreeMap::new(),
            totp: BTreeMap::new(),
            used: vec![],
        });
        let bytes = encrypt(&key, &data).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("secret-pw"));
        let back = decrypt(&key, &bytes).unwrap();
        assert_eq!(back.identities[0].email, "x@y.z");
        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(decrypt(&key, &bad).is_err());
        assert!(decrypt(&random_bytes::<32>(), &bytes).is_err());
    }

    #[test]
    fn passwords_are_strong_and_varied() {
        let a = new_password();
        let b = new_password();
        assert_eq!(a.len(), 20);
        assert_ne!(a, b);
        assert!(a.chars().any(|c| c.is_ascii_lowercase()));
        assert!(a.chars().any(|c| c.is_ascii_uppercase()));
        assert!(a.chars().any(|c| c.is_ascii_digit()));
        assert!(a.chars().any(|c| "!@#%^*-_+=".contains(c)));
    }

    #[test]
    fn account_sites() {
        let s = |u: &str| account_site(&Url::parse(u).unwrap()).unwrap();
        assert_eq!(s("https://accounts.google.com/x"), "google.com");
        assert_eq!(s("https://www.irctc.co.in/nget"), "irctc.co.in");
        assert_eq!(s("https://login.example.co.uk/"), "example.co.uk");
        assert_eq!(s("http://127.0.0.1:8080/"), "127.0.0.1");
        assert_eq!(s("http://localhost:3000/"), "localhost");
        assert_ne!(s("https://evil-google.com/"), s("https://google.com/"));
    }
}
