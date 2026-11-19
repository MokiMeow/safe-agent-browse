//! The JOSE pieces the Personal Agent Protocol needs: ES256 keys and JWS
//! compact signing, JWK thumbprints (RFC 7638), delegations, Session JWTs
//! and client assertions. Shapes follow the protocol's reference agent
//! (`kit/company/validate/jose.ts`).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::identity::vault::{now, random_bytes};

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// A random base64url id with 128 bits (22 characters).
pub fn random_id() -> String {
    b64url(&random_bytes::<16>())
}

pub fn sha256_b64(s: &str) -> String {
    b64url(&Sha256::digest(s.as_bytes()))
}

/// An ES256 key. The private scalar never leaves this type except through
/// `secret_b64` for the encrypted vault.
pub struct EcKey {
    key: SigningKey,
}

impl EcKey {
    pub fn generate() -> Self {
        loop {
            let b = random_bytes::<32>();
            if let Ok(key) = SigningKey::from_bytes(&b.into()) {
                return Self { key };
            }
        }
    }

    pub fn from_secret_b64(s: &str) -> Result<Self, String> {
        let b = b64url_decode(s).ok_or("bad key encoding")?;
        let arr: [u8; 32] = b.try_into().map_err(|_| "bad key length".to_string())?;
        SigningKey::from_bytes(&arr.into()).map(|key| Self { key }).map_err(|_| "bad key".into())
    }

    pub fn secret_b64(&self) -> String {
        b64url(&self.key.to_bytes())
    }

    /// The public key as a JWK with only kty, crv, x and y.
    pub fn public_jwk(&self) -> Value {
        public_jwk(self.key.verifying_key())
    }

    /// RFC 7638 thumbprint of the public key.
    pub fn thumbprint(&self) -> String {
        thumbprint(&self.public_jwk())
    }

    pub fn sign_jwt(&self, header: &Value, payload: &Value) -> String {
        let input = format!("{}.{}", b64url(header.to_string().as_bytes()), b64url(payload.to_string().as_bytes()));
        let sig: Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", b64url(&sig.to_bytes()))
    }
}

fn public_jwk(vk: &VerifyingKey) -> Value {
    let p = vk.to_encoded_point(false);
    json!({ "kty": "EC", "crv": "P-256", "x": b64url(p.x().map(|x| x.as_slice()).unwrap_or_default()), "y": b64url(p.y().map(|y| y.as_slice()).unwrap_or_default()) })
}

/// RFC 7638: SHA-256 over the required members in lexicographic order.
pub fn thumbprint(jwk: &Value) -> String {
    let s = |k: &str| jwk.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let canonical = format!(r#"{{"crv":{},"kty":{},"x":{},"y":{}}}"#, json!(s("crv")), json!(s("kty")), json!(s("x")), json!(s("y")));
    sha256_b64(&canonical)
}

/// Verify an ES256 JWS with a public JWK. Returns (header, payload).
pub fn verify_jwt(jwt: &str, jwk: &Value) -> Option<(Value, Value)> {
    let mut parts = jwt.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let x = b64url_decode(jwk.get("x")?.as_str()?)?;
    let y = b64url_decode(jwk.get("y")?.as_str()?)?;
    let mut sec1 = vec![4u8];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let vk = VerifyingKey::from_sec1_bytes(&sec1).ok()?;
    let sig = Signature::from_slice(&b64url_decode(s)?).ok()?;
    vk.verify(format!("{h}.{p}").as_bytes(), &sig).ok()?;
    Some((serde_json::from_slice(&b64url_decode(h)?).ok()?, serde_json::from_slice(&b64url_decode(p)?).ok()?))
}

/// A URL without its query and fragment, for `htu`.
pub fn htu(url: &Url) -> String {
    let mut u = url.clone();
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

/// The longest a delegation may live (spec 5.2).
pub const MAX_DELEGATION_SECONDS: u64 = 24 * 3600;
/// What tidegate uses: two hours from the hour it was made, as the
/// reference agent does, so timestamps cannot link delegations.
pub const DELEGATION_SECONDS: u64 = 2 * 3600;

/// A delegation JWT: the client's root key vouches for a delegated key.
/// It carries nothing about the User or any Company (spec 5.2).
pub fn sign_delegation(root: &EcKey, root_kid: &str, client_id: &str, delegated: &EcKey) -> (String, u64) {
    let t = now();
    let iat = t - t % 3600;
    let exp = iat + DELEGATION_SECONDS;
    let header = json!({ "alg": "ES256", "typ": "poppy-delegation+jwt", "kid": root_kid });
    let payload = json!({ "iss": client_id, "cnf": { "jwk": delegated.public_jwk() }, "iat": iat, "exp": exp, "jti": random_id() });
    (root.sign_jwt(&header, &payload), exp)
}

pub struct SessionClaims<'a> {
    pub client_id: &'a str,
    pub aud: &'a str,
    pub sid: &'a str,
    pub sub: &'a str,
    pub method: &'a str,
    pub url: &'a Url,
    pub access_token: Option<&'a str>,
}

/// A Session JWT for one request (spec 5.2). No `exp`: a new one is signed
/// for every request, including retries.
pub fn sign_session(delegated: &EcKey, delegation: &str, c: &SessionClaims) -> String {
    let header = json!({ "typ": "poppy-session+jwt", "alg": "ES256", "kid": delegated.thumbprint(), "poppy_dlg": delegation });
    let mut payload = Map::new();
    payload.insert("iss".into(), json!(c.client_id));
    payload.insert("aud".into(), json!(c.aud));
    payload.insert("sid".into(), json!(c.sid));
    payload.insert("sub".into(), json!(c.sub));
    payload.insert("htm".into(), json!(c.method.to_ascii_uppercase()));
    payload.insert("htu".into(), json!(htu(c.url)));
    payload.insert("iat".into(), json!(now()));
    payload.insert("jti".into(), json!(random_id()));
    if let Some(t) = c.access_token {
        payload.insert("ath".into(), json!(sha256_b64(t)));
    }
    delegated.sign_jwt(&header, &Value::Object(payload))
}

/// A private_key_jwt client assertion (RFC 7523) for token, revocation,
/// device and PAR requests: `aud` is the issuer, as a single string.
pub fn sign_assertion(root: &EcKey, root_kid: &str, client_id: &str, issuer: &str) -> String {
    let iat = now();
    let header = json!({ "alg": "ES256", "typ": "JWT", "kid": root_kid });
    let payload = json!({ "iss": client_id, "sub": client_id, "aud": issuer, "iat": iat, "exp": iat + 300, "jti": random_id() });
    root.sign_jwt(&header, &payload)
}

/// PKCE (RFC 7636, S256): (verifier, challenge).
pub fn pkce() -> (String, String) {
    let verifier = b64url(&random_bytes::<32>());
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7638_thumbprint_vector() {
        // RFC 7638 section 3.1 uses an RSA key; this EC vector is from RFC 8037's
        // style of check: compute over the canonical members only, ignoring extras.
        let jwk = json!({ "kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", "kid": "ignored" });
        let t = thumbprint(&jwk);
        assert_eq!(t.len(), 43);
        assert_eq!(t, sha256_b64(r#"{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#));
    }

    #[test]
    fn session_jwt_shape_and_signature() {
        let root = EcKey::generate();
        let delegated = EcKey::generate();
        let (dlg, exp) = sign_delegation(&root, "root-1", "https://agent.test/agent.json", &delegated);
        let (dh, dp) = verify_jwt(&dlg, &root.public_jwk()).expect("delegation verifies with the root key");
        assert_eq!(dh["typ"], "poppy-delegation+jwt");
        assert!(dp["exp"].as_u64().unwrap() - dp["iat"].as_u64().unwrap() <= MAX_DELEGATION_SECONDS);
        assert!(dp.get("sub").is_none() && dp.get("aud").is_none());
        assert!(dp["cnf"]["jwk"].get("d").is_none());
        assert!(exp > now());
        let url = Url::parse("https://shop.test/poppy/conversations?wait=10#x").unwrap();
        let jwt = sign_session(&delegated, &dlg, &SessionClaims { client_id: "https://agent.test/agent.json", aud: "https://shop.test", sid: &random_id(), sub: "u1", method: "post", url: &url, access_token: Some("tok") });
        let (h, p) = verify_jwt(&jwt, &delegated.public_jwk()).unwrap();
        assert_eq!(h["kid"], delegated.thumbprint());
        assert_eq!(h["poppy_dlg"], dlg);
        assert_eq!(p["htm"], "POST");
        assert_eq!(p["htu"], "https://shop.test/poppy/conversations");
        assert_eq!(p["ath"], sha256_b64("tok"));
        assert!(p.get("exp").is_none());
        assert!(verify_jwt(&jwt, &root.public_jwk()).is_none());
    }

    #[test]
    fn keys_round_trip_and_pkce() {
        let k = EcKey::generate();
        let back = EcKey::from_secret_b64(&k.secret_b64()).unwrap();
        assert_eq!(k.public_jwk(), back.public_jwk());
        let (v, c) = pkce();
        assert!(v.len() >= 43 && c.len() == 43 && v != c);
    }
}
