//! Tests for shared SSRF-safe outbound HTTP client and webhook HMAC helpers.

use std::time::Duration;

use axum::routing::get;
use axum::Router;
use dogploy_crypto::{FieldCipher, ResolvedSecrets};
use dogploy_server::api::git_http::{
    build_http_client, constant_time_eq_str, decrypt_secret_opt, validate_outbound_url,
    verify_github_hmac_sha256,
};
use dogploy_trpc::TrpcErrorCode;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

fn sign_github_payload(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

#[tokio::test]
async fn validate_outbound_url_blocks_metadata_and_obfuscated_ips() {
    let blocked = [
        // Cloud metadata endpoints
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.0.1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]/",
        // Unspecified / 0.0.0.0/8
        "http://0.0.0.0/",
        "http://0.1.2.3/",
        // Metadata hostnames
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.goog/",
        "http://instance-data/",
        // NAT64-embedded metadata IPv4
        "http://[64:ff9b::169.254.169.254]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[64:ff9b:1::a9fe:a9fe]/",
        // IPv4-mapped IPv6 metadata
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:100.100.100.200]/",
        // Non-canonical numeric IPv4 representations
        "http://2852039166/",
        "http://0xa9fea9fe/",
        "http://0xa9.0xfe.0xa9.0xfe/",
        "http://0251.0376.0251.0376/",
        "http://169.254.43518/",
    ];

    for url in blocked {
        let err = validate_outbound_url(url, true)
            .await
            .expect_err(&format!("expected URL to be blocked: {url}"));
        assert_eq!(err.code, TrpcErrorCode::BadRequest, "for URL {url}");
    }
}

#[tokio::test]
async fn validate_outbound_url_rejects_userinfo_bad_schemes_and_empty_host() {
    let invalid = [
        "not-a-url",
        "",
        "   ",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@github.com/org/repo",
        "https://user@github.com/org/repo",
        "https://:pass@github.com/org/repo",
        "http:///path",
        "https://",
        "https://example.com\nX-Injected: true",
    ];

    for url in invalid {
        let err = validate_outbound_url(url, true)
            .await
            .expect_err(&format!("expected URL to be rejected: {url}"));
        assert_eq!(err.code, TrpcErrorCode::BadRequest, "for URL {url}");
    }

    // Disallow http when allow_http == false
    let err = validate_outbound_url("http://192.168.1.10:3000/api/v1", false)
        .await
        .expect_err("http must be rejected when allow_http is false");
    assert_eq!(err.code, TrpcErrorCode::BadRequest);
}

#[tokio::test]
async fn validate_outbound_url_allows_lan_loopback_and_tailscale() {
    let allowed = [
        ("http://10.0.0.5:3000/api/v1", true),
        ("https://10.0.0.5:8443/api/v4", false),
        ("http://172.16.1.20/api", true),
        ("http://192.168.1.50:8080/hooks", true),
        ("http://100.64.0.10:3000/", true),
        ("https://100.127.255.254/api/v1", false),
        ("http://127.0.0.1:8080/callback", true),
        ("http://[::1]:8080/callback", true),
    ];

    for (url, allow_http) in allowed {
        let parsed = validate_outbound_url(url, allow_http)
            .await
            .unwrap_or_else(|err| panic!("expected URL to be allowed: {url}: {err}"));
        assert!(!parsed.as_str().is_empty());
    }
}

#[tokio::test]
async fn validate_outbound_url_fails_closed_on_dns_error() {
    let err = validate_outbound_url("https://nonexistent.invalid.example-dogploy-test/", false)
        .await
        .expect_err("DNS failure must fail closed");
    assert_eq!(err.code, TrpcErrorCode::BadRequest);
}

#[tokio::test]
async fn build_http_client_disables_automatic_redirects() {
    let app = Router::new()
        .route(
            "/start",
            get(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/target")],
                    "redirecting",
                )
            }),
        )
        .route("/target", get(|| async { "should not follow" }));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = build_http_client(Duration::from_secs(5)).expect("build client");
    let resp = client
        .get(format!("http://{addr}/start"))
        .send()
        .await
        .expect("send request");

    assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/target")
    );

    server.abort();
}

#[test]
fn verify_github_hmac_sha256_valid_tampered_and_malformed() {
    let secret = "whsec_test_secret_123";
    let body = br#"{"ref":"refs/heads/main","after":"abc123"}"#;
    let valid_sig = sign_github_payload(secret, body);

    assert!(verify_github_hmac_sha256(secret, body, &valid_sig));
    assert!(verify_github_hmac_sha256(
        secret,
        body,
        &valid_sig.to_ascii_uppercase().replace("SHA256=", "sha256=")
    ));

    // Tampered body
    assert!(!verify_github_hmac_sha256(secret, br#"{"ref":"refs/heads/dev"}"#, &valid_sig));
    // Wrong secret
    assert!(!verify_github_hmac_sha256("other_secret", body, &valid_sig));
    // Empty secret
    assert!(!verify_github_hmac_sha256("", body, &valid_sig));
    // Missing header / wrong prefix / malformed hex / wrong length
    assert!(!verify_github_hmac_sha256(secret, body, ""));
    assert!(!verify_github_hmac_sha256(secret, body, &valid_sig.replace("sha256=", "sha1=")));
    assert!(!verify_github_hmac_sha256(secret, body, "sha256=nothex"));
    assert!(!verify_github_hmac_sha256(secret, body, "sha256=deadbeef"));
}

#[test]
fn constant_time_eq_str_checks_equality() {
    assert!(constant_time_eq_str("token-abc", "token-abc"));
    assert!(constant_time_eq_str("", ""));
    assert!(!constant_time_eq_str("token-abc", "token-abd"));
    assert!(!constant_time_eq_str("short", "much-longer-string"));
}

#[test]
fn decrypt_secret_opt_roundtrips_and_redacts_errors() {
    let cipher = FieldCipher::new(
        &ResolvedSecrets {
            better_auth_secret: "test-auth-secret-for-git-http".to_owned(),
            encryption_secret: Some("test-encryption-key-for-git-http".to_owned()),
            allow_legacy_decrypt: false,
        },
        None,
    )
    .expect("cipher");
    let other_cipher = FieldCipher::new(
        &ResolvedSecrets {
            better_auth_secret: "other-auth-secret-for-git-http".to_owned(),
            encryption_secret: Some("different-encryption-key".to_owned()),
            allow_legacy_decrypt: false,
        },
        None,
    )
    .expect("other cipher");

    assert_eq!(decrypt_secret_opt(&cipher, None).expect("none"), None);
    assert_eq!(decrypt_secret_opt(&cipher, Some("")).expect("empty"), None);

    let enc = cipher.encrypt("ghp_super_secret_token").expect("encrypt");
    assert_eq!(
        decrypt_secret_opt(&cipher, Some(&enc)).expect("decrypt"),
        Some("ghp_super_secret_token".to_owned())
    );

    let err = decrypt_secret_opt(&other_cipher, Some(&enc))
        .expect_err("wrong cipher must fail closed");
    assert_eq!(err.code, TrpcErrorCode::InternalServerError);
    assert!(!err.message.contains("enc:v1:"));
    assert!(!err.message.contains(&enc));
    assert!(!err.message.contains("ghp_super_secret_token"));
}
