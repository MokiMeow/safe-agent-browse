//! Authenticator codes (TOTP, RFC 6238) for accounts the agent set up with
//! two-step sign-in. The secret stays in the vault; only a code is typed.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Totp {
    /// Base32 secret, upper case, no padding or spaces.
    pub secret: String,
    pub digits: u32,
    pub period: u64,
    /// SHA1, SHA256 or SHA512.
    pub algorithm: String,
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u64 = 0;
    let mut n = 0u32;
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = ALPHA.iter().position(|a| *a == c.to_ascii_uppercase() as u8)? as u64;
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default()
}

impl Totp {
    /// Accept a bare base32 secret or an otpauth://totp/... link (the text
    /// behind the QR code a site shows).
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        let mut t = Totp { secret: String::new(), digits: 6, period: 30, algorithm: "SHA1".into() };
        if input.to_ascii_lowercase().starts_with("otpauth://") {
            let u = url::Url::parse(input).map_err(|_| "not a valid otpauth link".to_string())?;
            if u.host_str().map(|h| h.to_ascii_lowercase()) != Some("totp".into()) {
                return Err("only time-based (totp) authenticator links are supported".into());
            }
            for (k, v) in u.query_pairs() {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => t.secret = percent_decode(&v),
                    "digits" => t.digits = v.parse().map_err(|_| "bad digits".to_string())?,
                    "period" => t.period = v.parse().map_err(|_| "bad period".to_string())?,
                    "algorithm" => t.algorithm = v.to_ascii_uppercase(),
                    _ => {}
                }
            }
        } else {
            t.secret = input.to_string();
        }
        t.secret = t.secret.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=').collect::<String>().to_ascii_uppercase();
        if base32_decode(&t.secret).map(|k| k.len()).unwrap_or(0) < 10 {
            return Err("the secret is not valid base32 or is too short".into());
        }
        if !(6..=8).contains(&t.digits) || t.period == 0 || t.period > 300 || !["SHA1", "SHA256", "SHA512"].contains(&t.algorithm.as_str()) {
            return Err("unsupported authenticator settings".into());
        }
        Ok(t)
    }

    pub fn code_at(&self, unix: u64) -> String {
        let key = base32_decode(&self.secret).unwrap_or_default();
        hotp(&key, unix / self.period, self.digits, &self.algorithm)
    }

    pub fn now(&self) -> String {
        self.code_at(super::vault::now())
    }

    /// Seconds until the current code changes.
    pub fn remaining(&self) -> u64 {
        self.period - super::vault::now() % self.period
    }
}

fn hotp(key: &[u8], counter: u64, digits: u32, algorithm: &str) -> String {
    let msg = counter.to_be_bytes();
    let mac: Vec<u8> = match algorithm {
        "SHA256" => {
            let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut m = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
    };
    let off = (mac[mac.len() - 1] & 0x0f) as usize;
    let bin = ((mac[off] as u32 & 0x7f) << 24) | ((mac[off + 1] as u32) << 16) | ((mac[off + 2] as u32) << 8) | mac[off + 3] as u32;
    format!("{:0width$}", bin % 10u32.pow(digits), width = digits as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B test vectors (8 digits).
    #[test]
    fn rfc6238_vectors() {
        let sha1 = b"12345678901234567890";
        let sha256 = b"12345678901234567890123456789012";
        let sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, a, b, c) in cases {
            assert_eq!(hotp(sha1, t / 30, 8, "SHA1"), *a, "sha1 at {t}");
            assert_eq!(hotp(sha256, t / 30, 8, "SHA256"), *b, "sha256 at {t}");
            assert_eq!(hotp(sha512, t / 30, 8, "SHA512"), *c, "sha512 at {t}");
        }
    }

    #[test]
    fn parses_secrets_and_links() {
        // "12345678901234567890" in base32.
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let t = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(t.secret, b32);
        assert_eq!(t.code_at(59), "287082");
        let l = Totp::parse(&format!("otpauth://totp/Example:agent%40x.com?secret={b32}&issuer=Example&digits=8")).unwrap();
        assert_eq!(l.digits, 8);
        assert_eq!(l.code_at(59), "94287082");
        assert!(Totp::parse("otpauth://hotp/x?secret=GEZDGNBV").is_err());
        assert!(Totp::parse("not base32 !!").is_err());
    }
}
