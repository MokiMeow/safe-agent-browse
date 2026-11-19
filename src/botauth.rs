//! Web Bot Auth: sign tidegate's own HTTP requests (RFC 9421 HTTP Message
//! Signatures, `tag="web-bot-auth"`) so sites and bot managers that verify
//! signed agents (Cloudflare, Akamai, DataDome) can recognise the agent
//! honestly, instead of guessing from fingerprints.
//!
//! Off unless the person turns it on (`TIDEGATE_BOT_AUTH=1` with a key from
//! `tidegate botauth init`): a signature identifies the agent. The form is
//! the one Cloudflare verifies today: `Signature-Agent` as a quoted string
//! and covered components `("@authority" "signature-agent")`.

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::identity::vault::{now, random_bytes, Vault};

/// How long a signature is good for.
pub const LIFETIME: u64 = 60;

#[derive(Serialize, Deserialize, Clone)]
pub struct BotAuthRecord {
    /// Ed25519 seed, base64url (vault only).
    pub seed: String,
    /// The HTTPS origin whose key directory lists this key, sent as
    /// Signature-Agent. Without it signatures carry no directory pointer.
    #[serde(default)]
    pub agent_url: Option<String>,
}

pub struct Signer {
    key: SigningKey,
    agent: Option<String>,
}

/// The `@authority` component: lower-case host, port only when not default.
pub fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    }
}

impl Signer {
    pub fn from_seed(seed: &[u8; 32], agent: Option<String>) -> Self {
        Self { key: SigningKey::from_bytes(seed), agent }
    }

    pub fn generate_record(agent_url: Option<String>) -> BotAuthRecord {
        BotAuthRecord { seed: URL_SAFE_NO_PAD.encode(random_bytes::<32>()), agent_url }
    }

    pub fn from_record(r: &BotAuthRecord) -> Result<Self, String> {
        let b = URL_SAFE_NO_PAD.decode(&r.seed).map_err(|_| "bad key".to_string())?;
        let seed: [u8; 32] = b.try_into().map_err(|_| "bad key length".to_string())?;
        Ok(Self::from_seed(&seed, r.agent_url.clone()))
    }

    /// The signer the fetcher uses, when the person turned signing on.
    pub fn from_env() -> Option<Self> {
        if !matches!(std::env::var("TIDEGATE_BOT_AUTH").as_deref(), Ok("1" | "true" | "on")) {
            return None;
        }
        let v = Vault::open_existing().ok().flatten()?;
        Self::from_record(v.data.botauth.as_ref()?).ok()
    }

    pub fn public_jwk(&self) -> Value {
        json!({ "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_bytes()) })
    }

    /// RFC 8037 / 7638 thumbprint: the keyid.
    pub fn keyid(&self) -> String {
        let x = URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_bytes());
        URL_SAFE_NO_PAD.encode(Sha256::digest(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#).as_bytes()))
    }

    /// The JWKS to host at `/.well-known/http-message-signatures-directory`.
    pub fn directory(&self) -> Value {
        let mut jwk = self.public_jwk();
        jwk["kid"] = json!(self.keyid());
        json!({ "keys": [jwk] })
    }

    /// Headers for one request, with explicit times and nonce (for tests).
    pub fn headers_at(&self, url: &Url, created: u64, expires: u64, nonce: &str, label: &str) -> Vec<(String, String)> {
        let agent_value = self.agent.as_ref().map(|a| format!("\"{a}\""));
        let components = if agent_value.is_some() { r#"("@authority" "signature-agent")"# } else { r#"("@authority")"# };
        let params = format!(r#"{components};created={created};keyid="{}";alg="ed25519";expires={expires};nonce="{nonce}";tag="web-bot-auth""#, self.keyid());
        let mut base = format!("\"@authority\": {}\n", authority(url));
        if let Some(a) = &agent_value {
            base.push_str(&format!("\"signature-agent\": {a}\n"));
        }
        base.push_str(&format!("\"@signature-params\": {params}"));
        let sig = self.key.sign(base.as_bytes());
        let mut out = Vec::new();
        if let Some(a) = agent_value {
            out.push(("signature-agent".into(), a));
        }
        out.push(("signature-input".into(), format!("{label}={params}")));
        out.push(("signature".into(), format!("{label}=:{}:", STANDARD.encode(sig.to_bytes()))));
        out
    }

    /// Headers for a request now: good for a minute, with a fresh nonce.
    pub fn headers(&self, url: &Url) -> Vec<(String, String)> {
        let created = now();
        self.headers_at(url, created, created + LIFETIME, &STANDARD.encode(random_bytes::<32>()), "sig1")
    }
}

/// The RFC 9421 Appendix B.1.4 test key, for checking the signer against
/// public verifiers. Never for real use.
pub fn rfc9421_test_signer(agent: Option<String>) -> Signer {
    let seed = URL_SAFE_NO_PAD.decode("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU").expect("valid test key");
    Signer::from_seed(&seed.try_into().expect("32 bytes"), agent)
}

#[cfg(test)]
mod tests {
    use super::*;

    // draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2.2 (the form
    // Cloudflare verifies), reproduced byte for byte.
    #[test]
    fn matches_the_published_vector() {
        let s = rfc9421_test_signer(Some("https://signature-agent.test".into()));
        assert_eq!(s.keyid(), "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
        let h = s.headers_at(
            &Url::parse("https://example.com/").unwrap(),
            1735689600,
            1735693200,
            "e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==",
            "sig2",
        );
        assert_eq!(h[0], ("signature-agent".into(), "\"https://signature-agent.test\"".into()));
        assert_eq!(h[1].1, r#"sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth""#);
        assert_eq!(h[2].1, "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:");
    }

    #[test]
    fn authority_keeps_only_non_default_ports() {
        assert_eq!(authority(&Url::parse("https://Example.COM/x").unwrap()), "example.com");
        assert_eq!(authority(&Url::parse("https://example.com:443/x").unwrap()), "example.com");
        assert_eq!(authority(&Url::parse("https://example.com:8443/x").unwrap()), "example.com:8443");
    }
}
