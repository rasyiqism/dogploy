//! Shared SSRF-safe outbound HTTP client and webhook cryptographic helpers.

use std::net::IpAddr;
use std::time::Duration;

use dogploy_crypto::FieldCipher;
use dogploy_trpc::{TrpcError, TrpcErrorCode};
use hmac::{Hmac, Mac};
use reqwest::redirect::Policy;
use reqwest::{Client, Url};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::net::lookup_host;

use crate::api::registry::{
    is_blocked_ip, is_blocked_metadata_hostname, is_non_canonical_numeric_ipv4,
};

type HmacSha256 = Hmac<Sha256>;

/// Validates an outbound HTTP/HTTPS URL against SSRF rules.
///
/// Reuses the IP blocklist from [`crate::api::registry`], blocking cloud metadata
/// endpoints (`169.254.169.254`, `169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`,
/// `fe80::/10`, `0.0.0.0/8`, NAT64-embedded blocked IPv4s, metadata hostnames, and
/// non-canonical numeric IPv4 forms), rejecting userinfo and invalid schemes, and
/// failing closed on DNS lookup failure or empty resolution.
///
/// RFC1918/LAN, loopback, and Tailscale `100.64.0.0/10` remain allowed for self-hosted
/// GitLab, Gitea, Bitbucket Server, and SMTP targets.
pub async fn validate_outbound_url(raw: &str, allow_http: bool) -> Result<Url, TrpcError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TrpcError::bad_request("Invalid outbound URL"));
    }

    let url = Url::parse(raw).map_err(|_| TrpcError::bad_request("Invalid outbound URL"))?;

    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        _ => {
            return Err(TrpcError::bad_request(
                "Outbound URL must use an allowed HTTP scheme",
            ));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(TrpcError::bad_request(
            "Outbound URL must not contain credentials",
        ));
    }

    let Some(host_raw) = url.host_str() else {
        return Err(TrpcError::bad_request("Outbound URL must include a host"));
    };

    let host_unbracketed = host_raw
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host_raw);
    let host = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();

    if host.is_empty() {
        return Err(TrpcError::bad_request("Outbound URL must include a host"));
    }

    if is_blocked_metadata_hostname(&host) || is_non_canonical_numeric_ipv4(&host) {
        return Err(TrpcError::bad_request("Outbound URL target is blocked"));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(TrpcError::bad_request("Outbound URL target is blocked"));
        }
        return Ok(url);
    }

    let port = url
        .port_or_known_default()
        .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });

    let addrs = lookup_host((host.as_str(), port))
        .await
        .map_err(|_| TrpcError::bad_request("Failed to resolve outbound host"))?;

    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_blocked_ip(addr.ip()) {
            return Err(TrpcError::bad_request("Outbound URL target is blocked"));
        }
    }
    if !resolved_any {
        return Err(TrpcError::bad_request("Failed to resolve outbound host"));
    }

    Ok(url)
}

/// Builds an outbound HTTP client with automatic redirects disabled so
/// redirect-based SSRF bypasses are impossible.
pub fn build_http_client(timeout: Duration) -> Result<Client, TrpcError> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to initialize HTTP client",
            )
        })
}

/// Verifies a GitHub `X-Hub-Signature-256` header (`sha256=<64 hex chars>`)
/// against `body` using HMAC-SHA256 and constant-time comparison.
pub fn verify_github_hmac_sha256(secret: &str, body: &[u8], signature_header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(hex_sig) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    if hex_sig.len() != 64 {
        return false;
    }

    let mut provided = [0u8; 32];
    if hex::decode_to_slice(hex_sig, &mut provided).is_err() {
        return false;
    }

    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();

    bool::from(expected.as_slice().ct_eq(&provided))
}

/// Compares two strings in constant time using `subtle::ConstantTimeEq`.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Decrypts an optional stored secret using `FieldCipher`, failing closed with
/// a redacted `INTERNAL_SERVER_ERROR` so ciphertext is never leaked.
pub fn decrypt_secret_opt(
    cipher: &FieldCipher,
    raw: Option<&str>,
) -> Result<Option<String>, TrpcError> {
    let Some(value) = raw.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    cipher.decrypt(value).map(Some).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to decrypt stored secret",
        )
    })
}
