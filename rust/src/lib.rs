//! Argus CSRF — signed double-submit + synchronizer. Mirrors node signNonce.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub fn sign_nonce(secret: &str, nonce: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(nonce.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

pub fn verify(cookie_token: Option<&str>, submitted: Option<&str>, secret: &str) -> bool {
    let (cookie_token, submitted) = match (cookie_token, submitted) {
        (Some(c), Some(s)) if !c.is_empty() && !s.is_empty() => (c, s),
        _ => return false,
    };
    let dot = match cookie_token.find('.') {
        Some(d) if d > 0 && d < cookie_token.len() - 1 => d,
        _ => return false,
    };
    let nonce = &cookie_token[..dot];
    let sig = &cookie_token[dot + 1..];
    let expected = sign_nonce(secret, nonce);
    if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
        return false;
    }
    constant_time_eq(cookie_token.as_bytes(), submitted.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    d == 0
}
