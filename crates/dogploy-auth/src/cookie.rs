//! Cookie signing/verification and API key hashing compatible with `better-auth` 1.6.23 / `better-call`.

use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use dogploy_crypto::HARDCODED_LEGACY_SECRET;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::AuthError;

type HmacSha256 = Hmac<Sha256>;

/// Session cookie name used by `better-auth` in self-hosted Dokploy (HTTP and HTTPS).
pub const SESSION_COOKIE_NAME: &str = "better-auth.session_token";

/// Session TTL matching Dokploy's `session.expiresIn` (3 days).
pub const SESSION_TTL_SECONDS: i64 = 60 * 60 * 24 * 3;

/// Rejects empty, whitespace-only, or hardcoded legacy secrets.
pub(crate) fn validate_secret(secret: &str) -> Result<(), AuthError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() || trimmed == HARDCODED_LEGACY_SECRET {
        return Err(AuthError::InsecureSecret);
    }
    Ok(())
}

/// Signs a raw session token in `better-call`'s format:
/// `<token>.<base64_standard_padded(HMAC-SHA256(secret, token))>`.
pub fn sign_session_token(token: &str, secret: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(token.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    format!("{token}.{signature}")
}

/// Verifies a `better-call` / `better-auth` signed cookie value.
///
/// Strictly percent-decodes `%2B`/`%2F`/`%3D` (and any valid UTF-8 percent escape),
/// splits on the last `.` (matching `lastIndexOf('.')`), and verifies the
/// standard-base64 HMAC-SHA256 signature in constant time.
pub fn verify_signed_cookie(raw_cookie_value: &str, secret: &str) -> Option<String> {
    if validate_secret(secret).is_err() {
        return None;
    }

    let decoded = percent_decode_strict(raw_cookie_value)?;
    let (token, sig_b64) = decoded.rsplit_once('.')?;
    if token.is_empty() || sig_b64.is_empty() {
        return None;
    }

    let sig_bytes = STANDARD.decode(sig_b64).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(token.as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;

    Some(token.to_owned())
}

/// Hashes an API key with SHA-256 encoded as base64url without padding,
/// matching `@better-auth/api-key` 1.6.23 `defaultKeyHasher`.
pub(crate) fn hash_api_key(raw_key: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw_key.as_bytes()))
}

/// Generates a 256-bit cryptographically random session token (base64url, unpadded).
pub(crate) fn generate_token() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Generates a 128-bit cryptographically random URL-safe identifier.
pub(crate) fn generate_id() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Extracts a named cookie value from request `Cookie` headers.
pub(crate) fn extract_cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for header_val in headers.get_all(header::COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let value = v.trim();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

/// Builds a `Set-Cookie` header value matching self-hosted Dokploy attributes.
pub(crate) fn build_set_session_cookie(token: &str, secret: &str, secure: bool) -> String {
    let signed = sign_session_token(token, secret);
    let encoded = percent_encode_component(&signed);
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={encoded}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Builds a `Set-Cookie` header value that clears the session cookie immediately.
pub(crate) fn build_clear_session_cookie(secure: bool) -> String {
    let mut cookie = format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Percent-encodes a string matching JS `encodeURIComponent` (`+`, `/`, `=` are encoded).
pub(crate) fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

/// Decodes `%XX` escapes strictly, returning `None` on malformed escapes or invalid UTF-8.
fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = from_hex(bytes[i + 1])?;
            let lo = from_hex(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
