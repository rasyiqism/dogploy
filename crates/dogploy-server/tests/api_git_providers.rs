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

// ============================================================================
// Unit tests for GitHub URL derivation and RS256 JWT signing
// ============================================================================

#[test]
fn derive_github_api_url_handles_dotcom_ghe_and_ghes() {
    use dogploy_server::api::github::{derive_github_api_url, normalize_github_url};

    assert_eq!(
        normalize_github_url(None).expect("default"),
        "https://github.com"
    );
    assert_eq!(
        derive_github_api_url(Some("https://github.com")).expect("dotcom"),
        "https://api.github.com"
    );
    assert_eq!(
        derive_github_api_url(Some("https://www.github.com")).expect("www"),
        "https://api.github.com"
    );
    assert_eq!(
        derive_github_api_url(Some("https://acme.ghe.com")).expect("ghe"),
        "https://api.acme.ghe.com"
    );
    assert_eq!(
        derive_github_api_url(Some("git.corp.example.com")).expect("ghes bare"),
        "https://git.corp.example.com/api/v3"
    );
    assert_eq!(
        derive_github_api_url(Some("https://git.corp.example.com:8443")).expect("ghes port"),
        "https://git.corp.example.com:8443/api/v3"
    );

    assert!(normalize_github_url(Some("http://github.com")).is_err());
    assert!(normalize_github_url(Some("https://user:pass@github.com")).is_err());
    assert!(normalize_github_url(Some("https://localhost")).is_err());
}

#[test]
fn create_github_app_jwt_signs_valid_rs256_token() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use dogploy_server::api::github::create_github_app_jwt;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::RsaPrivateKey;
    use serde_json::Value;

    let mut rng = rand::thread_rng();
    let key = RsaPrivateKey::new(&mut rng, 2048).expect("generate 2048-bit rsa key");
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode pkcs8 pem")
        .to_string();

    let jwt = create_github_app_jwt(123456, &pem).expect("sign jwt");
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated parts");

    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64"))
            .expect("header json");
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "JWT");

    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("payload b64"))
            .expect("payload json");
    assert_eq!(payload["iss"], 123456);
    assert!(payload["exp"].as_i64().unwrap() > payload["iat"].as_i64().unwrap());
    assert!(!parts[2].is_empty());
}

// ============================================================================
// Postgres 16 Integration Tests for gitProvider & github routers
// ============================================================================

#[cfg(test)]
mod pg_integration {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use chrono::{Duration as ChronoDuration, Utc};
    use dogploy_auth::{sign_session_token, AuthState, SESSION_COOKIE_NAME};
    use dogploy_crypto::{resolve_secrets, FieldCipher, ENCRYPTION_PREFIX};
    use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
    use dogploy_queue::DeploymentQueue;
    use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
    use dogploy_server::api::{build_trpc_router, AppServices};
    use dogploy_server::{build_app, AppState};
    use serde_json::{json, Value};
    use sqlx::Row;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TEST_SECRET: &str =
        "api-git-providers-test-secret-do-not-use-in-production-0123456789";

    struct RawResponse {
        status: u16,
        body: Vec<u8>,
    }

    impl RawResponse {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }

        fn json(&self) -> Value {
            serde_json::from_slice(&self.body)
                .unwrap_or_else(|e| panic!("expected JSON body, got {:?}: {e}", self.text()))
        }

        fn trpc_data(&self) -> Value {
            let v = self.json();
            v.pointer("/result/data/json")
                .or_else(|| v.pointer("/result/data"))
                .cloned()
                .unwrap_or_else(|| panic!("expected tRPC result envelope, got {v}"))
        }

        fn trpc_error_code(&self) -> String {
            let v = self.json();
            v.pointer("/error/json/data/code")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| panic!("expected tRPC error code, got {}", self.text()))
        }
    }

    fn replace_database_in_url(base_url: &str, db_name: &str) -> String {
        let (without_query, query) = match base_url.split_once('?') {
            Some((prefix, q)) => (prefix, Some(q)),
            None => (base_url, None),
        };
        let Some((authority_and_scheme, _)) = without_query.rsplit_once('/') else {
            panic!("TEST_DATABASE_URL must contain a database path: {base_url}");
        };
        match query {
            Some(q) => format!("{authority_and_scheme}/{db_name}?{q}"),
            None => format!("{authority_and_scheme}/{db_name}"),
        }
    }

    async fn setup_temp_db(admin_url: &str) -> (String, PgPool) {
        let admin_pool = connect_pool(&DbConfig {
            database_url: admin_url.to_owned(),
            min_connections: 1,
            max_connections: 2,
            allow_schema_mismatch: false,
        })
        .await
        .expect("connect to TEST_DATABASE_URL");

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let db_name = format!("dogploy_api_git_{}_{}", std::process::id(), nanos);

        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
            .execute(&admin_pool)
            .await
            .expect("create temp database");
        admin_pool.close().await;

        let db_url = replace_database_in_url(admin_url, &db_name);
        let pool = connect_pool(&DbConfig {
            database_url: db_url,
            min_connections: 1,
            max_connections: 8,
            allow_schema_mismatch: false,
        })
        .await
        .expect("connect to temp database");

        let migrations_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations-upstream");
        let migrations = load_journal_migrations(&migrations_dir).expect("load migrations");
        apply_migrations(&pool, &migrations, false)
            .await
            .expect("apply migrations");

        (db_name, pool)
    }

    async fn teardown_temp_db(admin_url: &str, db_name: &str, pool: PgPool) {
        pool.close().await;
        let admin_pool = connect_pool(&DbConfig {
            database_url: admin_url.to_owned(),
            min_connections: 1,
            max_connections: 2,
            allow_schema_mismatch: false,
        })
        .await
        .expect("reconnect admin pool");

        let _ = sqlx::query(
            r#"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()"#,
        )
        .bind(db_name)
        .execute(&admin_pool)
        .await;
        let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
            .execute(&admin_pool)
            .await;
        admin_pool.close().await;
    }

    struct TestServer {
        addr: std::net::SocketAddr,
        services: Arc<AppServices>,
        handle: tokio::task::JoinHandle<()>,
    }

    async fn spawn_server(pool: PgPool) -> TestServer {
        let secrets = resolve_secrets(
            |k| match k {
                "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
                _ => None,
            },
            false,
        )
        .expect("resolve test secrets");
        let cipher = FieldCipher::new(&secrets, None).expect("cipher");
        let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));
        let paths = BasePaths::new(std::env::temp_dir().join("dogploy-test-git"));
        let queue = DeploymentQueue::new(
            Arc::new(|_| 1),
            Arc::new(|_| Box::pin(async { Err("unused in test".to_owned()) })),
        );
        let services = Arc::new(AppServices::new(
            pool,
            cipher,
            SshPool::new(SshPoolConfig::default()),
            None,
            queue,
            auth,
            paths,
            false,
        ));
        let trpc_router = Arc::new(build_trpc_router(Arc::clone(&services)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let state = AppState::new(
            Arc::clone(&services),
            trpc_router,
            None,
            "127.0.0.1".to_owned(),
            addr.port(),
        );
        let app = build_app(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        TestServer {
            addr,
            services,
            handle,
        }
    }

    async fn raw_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> RawResponse {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let body_bytes = body.map(str::as_bytes).unwrap_or(b"");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.expect("write headers");
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await.expect("write body");
        }

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let header_str = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .expect("HTTP status");
        RawResponse {
            status,
            body: raw[split + 4..].to_vec(),
        }
    }

    async fn trpc_query(
        server: &TestServer,
        cookie: &str,
        proc_name: &str,
        input: Value,
    ) -> RawResponse {
        let envelope = json!({ "json": input }).to_string();
        let encoded = urlencoding::encode(&envelope);
        let path = format!("/api/trpc/{proc_name}?input={encoded}");
        raw_request(server.addr, "GET", &path, Some(cookie), None).await
    }

    async fn trpc_mutate(
        server: &TestServer,
        cookie: &str,
        proc_name: &str,
        input: Value,
    ) -> RawResponse {
        let body = json!({ "json": input }).to_string();
        let path = format!("/api/trpc/{proc_name}");
        raw_request(server.addr, "POST", &path, Some(cookie), Some(&body)).await
    }

    async fn seed_user_and_session(
        server: &TestServer,
        user_id: &str,
        org_id: &str,
        role: &str,
        can_git_providers: bool,
        accessed_git_providers: &[&str],
    ) -> String {
        let now = Utc::now().naive_utc();
        let email = format!("{user_id}@example.com");

        let created_str = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO "user" (
                "id", "firstName", "lastName", "email", "email_verified",
                "createdAt", "created_at", "updated_at", "role", "two_factor_enabled"
            )
            VALUES ($1, 'Test', 'User', $2, true, $3, $4, $4, $5, false)
            ON CONFLICT ("id") DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(&email)
        .bind(&created_str)
        .bind(now)
        .bind(if role == "owner" { "owner" } else { "user" })
        .execute(&server.services.pool)
        .await
        .expect("insert user");

        sqlx::query(
            r#"
            INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT ("id") DO NOTHING
            "#,
        )
        .bind(org_id)
        .bind(format!("Org {org_id}"))
        .bind(org_id)
        .bind(now)
        .bind(user_id)
        .execute(&server.services.pool)
        .await
        .expect("insert org");

        let member_id = format!("mem-{user_id}-{org_id}");
        let accessed: Vec<String> = accessed_git_providers
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        sqlx::query(
            r#"
            INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "canAccessToGitProviders", "accessedGitProviders")
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(&member_id)
        .bind(org_id)
        .bind(user_id)
        .bind(role)
        .bind(now)
        .bind(can_git_providers)
        .bind(&accessed)
        .execute(&server.services.pool)
        .await
        .expect("insert member");

        let session_id = format!("sess-{user_id}-{org_id}");
        let token = URL_SAFE_NO_PAD.encode(format!("tok-{user_id}-{org_id}"));
        let expires = (Utc::now() + ChronoDuration::hours(24)).naive_utc();
        sqlx::query(
            r#"
            INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
            VALUES ($1, $2, $3, $4, $4, $5, $6)
            "#,
        )
        .bind(&session_id)
        .bind(expires)
        .bind(&token)
        .bind(now)
        .bind(user_id)
        .bind(org_id)
        .execute(&server.services.pool)
        .await
        .expect("insert session");

        let signed = sign_session_token(&token, TEST_SECRET);
        format!("{SESSION_COOKIE_NAME}={signed}")
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_github_provider(
        server: &TestServer,
        gp_id: &str,
        gh_id: &str,
        org_id: &str,
        user_id: &str,
        name: &str,
        shared: bool,
        priv_key_plain: &str,
        webhook_plain: &str,
        client_secret_plain: &str,
    ) {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            INSERT INTO "git_provider" ("gitProviderId", "name", "providerType", "createdAt", "organizationId", "userId", "sharedWithOrganization", "excludedRepositories")
            VALUES ($1, $2, 'github', $3, $4, $5, $6, '[]'::jsonb)
            "#,
        )
        .bind(gp_id)
        .bind(name)
        .bind(&now)
        .bind(org_id)
        .bind(user_id)
        .bind(shared)
        .execute(&server.services.pool)
        .await
        .expect("insert git_provider");

        let enc_priv = server.services.cipher.encrypt(priv_key_plain).expect("enc priv");
        let enc_wh = server.services.cipher.encrypt(webhook_plain).expect("enc wh");
        let enc_cs = server.services.cipher.encrypt(client_secret_plain).expect("enc cs");

        sqlx::query(
            r#"
            INSERT INTO "github" ("githubId", "githubAppName", "githubAppId", "githubClientId", "githubClientSecret", "githubInstallationId", "githubPrivateKey", "githubWebhookSecret", "githubUrl", "gitProviderId")
            VALUES ($1, 'my-gh-app', 4242, 'cid-123', $2, 'inst-99', $3, $4, 'https://github.com', $5)
            "#,
        )
        .bind(gh_id)
        .bind(&enc_cs)
        .bind(&enc_priv)
        .bind(&enc_wh)
        .bind(gp_id)
        .execute(&server.services.pool)
        .await
        .expect("insert github");
    }

    #[tokio::test]
    async fn git_provider_and_github_full_security_and_rbac_flow() {
        let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("skipping pg_integration test: TEST_DATABASE_URL not set");
            return;
        };

        let (db_name, pool) = setup_temp_db(&admin_url).await;
        let server = spawn_server(pool).await;

        let owner_a = seed_user_and_session(&server, "u-owner-a", "org-a", "owner", true, &[]).await;
        let owner_b = seed_user_and_session(&server, "u-owner-b", "org-b", "owner", true, &[]).await;

        seed_github_provider(
            &server,
            "gp-a1",
            "gh-a1",
            "org-a",
            "u-owner-a",
            "Org A Primary",
            false,
            "SUPER-SECRET-PRIVATE-KEY-VALUE",
            "SUPER-SECRET-WEBHOOK-VALUE",
            "SUPER-SECRET-CLIENT-VALUE",
        )
        .await;

        seed_github_provider(
            &server,
            "gp-a2",
            "gh-a2",
            "org-a",
            "u-owner-a",
            "Org A Assigned",
            false,
            "ANOTHER-SECRET-PRIVATE-KEY",
            "ANOTHER-SECRET-WEBHOOK",
            "ANOTHER-SECRET-CLIENT",
        )
        .await;

        let member_none =
            seed_user_and_session(&server, "u-mem-none", "org-a", "member", true, &[]).await;
        let member_assigned = seed_user_and_session(
            &server,
            "u-mem-assigned",
            "org-a",
            "member",
            true,
            &["gp-a2"],
        )
        .await;

        // 1. Secret redaction: github.one, github.githubProviders, gitProvider.getAll NEVER return secrets or enc:v1:
        let one_res = trpc_query(&server, &owner_a, "github.one", json!({ "githubId": "gh-a1" })).await;
        assert_eq!(one_res.status, 200, "body: {}", one_res.text());
        let one_text = one_res.text();
        for forbidden in [
            "SUPER-SECRET-PRIVATE-KEY-VALUE",
            "SUPER-SECRET-WEBHOOK-VALUE",
            "SUPER-SECRET-CLIENT-VALUE",
            ENCRYPTION_PREFIX,
        ] {
            assert!(!one_text.contains(forbidden), "leaked {forbidden} in github.one: {one_text}");
        }
        let one_data = one_res.trpc_data();
        assert!(one_data["githubPrivateKey"].is_null());
        assert!(one_data["githubWebhookSecret"].is_null());
        assert!(one_data["githubClientSecret"].is_null());

        let ghp_res = trpc_query(&server, &owner_a, "github.githubProviders", json!({})).await;
        assert_eq!(ghp_res.status, 200);
        let ghp_text = ghp_res.text();
        assert!(!ghp_text.contains("SUPER-SECRET"));
        assert!(!ghp_text.contains(ENCRYPTION_PREFIX));
        assert_eq!(ghp_res.trpc_data().as_array().unwrap().len(), 2);

        let all_res = trpc_query(&server, &owner_a, "gitProvider.getAll", json!({})).await;
        assert_eq!(all_res.status, 200);
        let all_text = all_res.text();
        assert!(!all_text.contains("SUPER-SECRET"));
        assert!(!all_text.contains(ENCRYPTION_PREFIX));
        assert_eq!(all_res.trpc_data().as_array().unwrap().len(), 2);

        // 2. Cross-org denial (NOT_FOUND)
        for (proc_name, input) in [
            ("github.one", json!({ "githubId": "gh-a1" })),
            ("github.getGithubRepositories", json!({ "githubId": "gh-a1" })),
            ("github.getGithubBranches", json!({ "githubId": "gh-a1", "owner": "octocat", "repo": "hello" })),
            ("gitProvider.repositoryExclusions", json!({ "gitProviderId": "gp-a1" })),
        ] {
            let r = trpc_query(&server, &owner_b, proc_name, input).await;
            assert_eq!(r.trpc_error_code(), "NOT_FOUND", "cross-org {proc_name}: {}", r.text());
        }
        for (proc_name, input) in [
            ("github.testConnection", json!({ "githubId": "gh-a1" })),
            ("github.update", json!({ "githubId": "gh-a1", "name": "Hacked", "gitProviderId": "gp-a1" })),
            ("gitProvider.toggleShare", json!({ "gitProviderId": "gp-a1", "sharedWithOrganization": true })),
            ("gitProvider.updateRepositoryExclusions", json!({ "gitProviderId": "gp-a1", "excludedRepositories": [] })),
            ("gitProvider.remove", json!({ "gitProviderId": "gp-a1" })),
        ] {
            let r = trpc_mutate(&server, &owner_b, proc_name, input).await;
            assert_eq!(r.trpc_error_code(), "NOT_FOUND", "cross-org {proc_name}: {}", r.text());
        }

        // 3. accessedGitProviders RBAC
        let mem_none_all = trpc_query(&server, &member_none, "gitProvider.getAll", json!({})).await;
        assert_eq!(mem_none_all.trpc_data(), json!([]));
        let mem_none_one = trpc_query(&server, &member_none, "github.one", json!({ "githubId": "gh-a1" })).await;
        assert_eq!(mem_none_one.trpc_error_code(), "FORBIDDEN");

        let mem_assigned_all = trpc_query(&server, &member_assigned, "gitProvider.getAll", json!({})).await;
        let assigned_arr = mem_assigned_all.trpc_data();
        assert_eq!(assigned_arr.as_array().unwrap().len(), 1);
        assert_eq!(assigned_arr[0]["gitProviderId"], "gp-a2");
        let mem_assigned_one = trpc_query(&server, &member_assigned, "github.one", json!({ "githubId": "gh-a2" })).await;
        assert_eq!(mem_assigned_one.status, 200);
        assert!(mem_assigned_one.trpc_data()["githubPrivateKey"].is_null());

        // 4. allForPermissions: owner allowed, member forbidden
        let afp_owner = trpc_query(&server, &owner_a, "gitProvider.allForPermissions", json!({})).await;
        assert_eq!(afp_owner.status, 200);
        assert_eq!(afp_owner.trpc_data().as_array().unwrap().len(), 2);
        let afp_mem = trpc_query(&server, &member_assigned, "gitProvider.allForPermissions", json!({})).await;
        assert_eq!(afp_mem.trpc_error_code(), "FORBIDDEN");

        // 5. toggleShare: non-owner forbidden, owner succeeds and exposes to org members
        let ts_mem = trpc_mutate(
            &server,
            &member_assigned,
            "gitProvider.toggleShare",
            json!({ "gitProviderId": "gp-a2", "sharedWithOrganization": true }),
        )
        .await;
        assert_eq!(ts_mem.trpc_error_code(), "FORBIDDEN");

        let ts_owner = trpc_mutate(
            &server,
            &owner_a,
            "gitProvider.toggleShare",
            json!({ "gitProviderId": "gp-a1", "sharedWithOrganization": true }),
        )
        .await;
        assert_eq!(ts_owner.status, 200);
        assert_eq!(ts_owner.trpc_data()["sharedWithOrganization"], true);

        let mem_none_after = trpc_query(&server, &member_none, "gitProvider.getAll", json!({})).await;
        assert_eq!(mem_none_after.trpc_data().as_array().unwrap().len(), 1);
        assert_eq!(mem_none_after.trpc_data()[0]["gitProviderId"], "gp-a1");

        // 6. repositoryExclusions & updateRepositoryExclusions
        let excl_mem = trpc_mutate(
            &server,
            &member_none,
            "gitProvider.updateRepositoryExclusions",
            json!({ "gitProviderId": "gp-a1", "excludedRepositories": [{ "id": "1", "name": "org/a" }] }),
        )
        .await;
        assert_eq!(excl_mem.trpc_error_code(), "FORBIDDEN");

        let excl_upd = trpc_mutate(
            &server,
            &owner_a,
            "gitProvider.updateRepositoryExclusions",
            json!({
                "gitProviderId": "gp-a1",
                "excludedRepositories": [
                    { "id": "101", "name": "acme/old-name" },
                    { "id": "102", "name": "acme/secret" },
                    { "id": "101", "name": "acme/new-name" }
                ]
            }),
        )
        .await;
        assert_eq!(excl_upd.status, 200, "body: {}", excl_upd.text());
        assert_eq!(
            excl_upd.trpc_data(),
            json!([
                { "id": "101", "name": "acme/new-name" },
                { "id": "102", "name": "acme/secret" }
            ])
        );

        let excl_get = trpc_query(
            &server,
            &owner_a,
            "gitProvider.repositoryExclusions",
            json!({ "gitProviderId": "gp-a1" }),
        )
        .await;
        assert_eq!(excl_get.status, 200);
        assert_eq!(excl_get.trpc_data()["excludedRepositories"].as_array().unwrap().len(), 2);
        // Provider has a fake private key so upstream fetch fails cleanly with listError populated
        assert!(excl_get.trpc_data()["listError"].is_string());

        // 7. github.update: non-owner members with gitProviders.create and shared/assigned access get FORBIDDEN
        let upd_shared_mem = trpc_mutate(
            &server,
            &member_none,
            "github.update",
            json!({
                "githubId": "gh-a1",
                "name": "Hijacked Shared",
                "gitProviderId": "gp-a1",
                "githubPrivateKey": "EVIL-KEY"
            }),
        )
        .await;
        assert_eq!(upd_shared_mem.trpc_error_code(), "FORBIDDEN");

        let upd_assigned_mem = trpc_mutate(
            &server,
            &member_assigned,
            "github.update",
            json!({
                "githubId": "gh-a2",
                "name": "Hijacked Assigned",
                "gitProviderId": "gp-a2",
                "githubPrivateKey": "EVIL-KEY"
            }),
        )
        .await;
        assert_eq!(upd_assigned_mem.trpc_error_code(), "FORBIDDEN");

        // 7b. github.update encrypts secrets on write & never returns them
        let upd_res = trpc_mutate(
            &server,
            &owner_a,
            "github.update",
            json!({
                "githubId": "gh-a1",
                "name": "Org A Renamed",
                "gitProviderId": "gp-wrong-id",
                "githubAppName": "renamed-app",
                "githubPrivateKey": "UPDATED-PRIV-KEY",
                "githubWebhookSecret": "UPDATED-WEBHOOK-SECRET"
            }),
        )
        .await;
        assert_eq!(upd_res.status, 200, "body: {}", upd_res.text());
        assert!(!upd_res.text().contains("UPDATED-PRIV-KEY"));
        assert!(!upd_res.text().contains("UPDATED-WEBHOOK-SECRET"));

        let row = sqlx::query(
            r#"SELECT "githubPrivateKey", "githubWebhookSecret", "githubAppName" FROM "github" WHERE "githubId" = 'gh-a1'"#,
        )
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch updated github");
        let stored_priv: String = row.get("githubPrivateKey");
        let stored_wh: String = row.get("githubWebhookSecret");
        let stored_app: String = row.get("githubAppName");
        assert!(stored_priv.starts_with(ENCRYPTION_PREFIX));
        assert!(stored_wh.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&stored_priv).unwrap(), "UPDATED-PRIV-KEY");
        assert_eq!(server.services.cipher.decrypt(&stored_wh).unwrap(), "UPDATED-WEBHOOK-SECRET");
        assert_eq!(stored_app, "renamed-app");

        // 8. gitProvider.remove: member cannot delete owner's provider, owner can
        let rm_mem = trpc_mutate(
            &server,
            &member_assigned,
            "gitProvider.remove",
            json!({ "gitProviderId": "gp-a2" }),
        )
        .await;
        assert_eq!(rm_mem.trpc_error_code(), "FORBIDDEN");

        let rm_owner = trpc_mutate(
            &server,
            &owner_a,
            "gitProvider.remove",
            json!({ "gitProviderId": "gp-a2" }),
        )
        .await;
        assert_eq!(rm_owner.status, 200, "body: {}", rm_owner.text());
        assert_eq!(rm_owner.trpc_data()["gitProviderId"], "gp-a2");

        let rm_missing = trpc_mutate(
            &server,
            &owner_a,
            "gitProvider.remove",
            json!({ "gitProviderId": "gp-a2" }),
        )
        .await;
        assert_eq!(rm_missing.trpc_error_code(), "NOT_FOUND");

        server.handle.abort();
        let pool = server.services.pool.clone();
        teardown_temp_db(&admin_url, &db_name, pool).await;
    }

    #[tokio::test]
    async fn gitlab_and_bitbucket_security_rbac_ssrf_and_mock_http_flow() {
        use axum::extract::{Path, Query};
        use axum::routing::{get, post};
        use axum::{http::HeaderMap, Json, Router};
        use dogploy_server::api::bitbucket::{
            fetch_bitbucket_branches_with_base, fetch_bitbucket_repositories_with_base,
        };
        use std::collections::HashMap;

        let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("skipping pg_integration test: TEST_DATABASE_URL not set");
            return;
        };

        let (db_name, pool) = setup_temp_db(&admin_url).await;
        let server = spawn_server(pool).await;

        let owner_a = seed_user_and_session(&server, "u-gl-owner-a", "org-gl-a", "owner", true, &[]).await;
        let owner_b = seed_user_and_session(&server, "u-gl-owner-b", "org-gl-b", "owner", true, &[]).await;
        let shared_member = seed_user_and_session(&server, "u-gl-mem-a", "org-gl-a", "member", true, &[]).await;

        // Spawn local mock GitLab & Bitbucket HTTP server on 127.0.0.1:0
        let mock_app = Router::new()
            .route(
                "/oauth/token",
                post(|body: String| async move {
                    if !body.contains("grant_type=refresh_token")
                        || !body.contains("refresh_token=gl-refresh-plain")
                    {
                        return (
                            axum::http::StatusCode::UNAUTHORIZED,
                            Json(json!({ "error": "invalid_grant" })),
                        );
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({
                            "access_token": "gl-access-refreshed",
                            "refresh_token": "gl-refresh-refreshed",
                            "expires_in": 7200
                        })),
                    )
                }),
            )
            .route(
                "/api/v4/projects",
                get(|headers: HeaderMap, Query(params): Query<HashMap<String, String>>| async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                    if auth != "Bearer gl-access-plain" {
                        return (axum::http::StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" })));
                    }
                    let page = params.get("page").map(String::as_str).unwrap_or("1");
                    let body = if page == "1" {
                        json!([
                            {
                                "id": 10,
                                "name": "alpha",
                                "path_with_namespace": "alice/alpha",
                                "namespace": { "path": "alice", "full_path": "alice", "kind": "user" }
                            },
                            {
                                "id": 11,
                                "name": "beta",
                                "path_with_namespace": "team-x/beta",
                                "namespace": { "path": "team-x", "full_path": "team-x", "kind": "group" }
                            },
                            {
                                "id": 12,
                                "name": "excluded-repo",
                                "path_with_namespace": "team-x/excluded-repo",
                                "namespace": { "path": "team-x", "full_path": "team-x", "kind": "group" }
                            },
                            {
                                "id": 13,
                                "name": "sibling-prefix-repo",
                                "path_with_namespace": "team-x-other/sibling",
                                "namespace": { "path": "team-x-other", "full_path": "team-x-other", "kind": "group" }
                            }
                        ])
                    } else {
                        json!([])
                    };
                    (axum::http::StatusCode::OK, Json(body))
                }),
            )
            .route(
                "/api/v4/projects/{id}/repository/branches",
                get(|headers: HeaderMap, Path(id): Path<i64>, Query(params): Query<HashMap<String, String>>| async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                    if (auth != "Bearer gl-access-plain" && auth != "Bearer gl-access-refreshed") || id != 11 {
                        return (axum::http::StatusCode::NOT_FOUND, Json(json!([])));
                    }
                    let page = params.get("page").map(String::as_str).unwrap_or("1");
                    let body = if page == "1" {
                        json!([
                            { "name": "main", "commit": { "id": "abc123" } },
                            { "name": "develop", "commit": { "id": "def456" } }
                        ])
                    } else {
                        json!([])
                    };
                    (axum::http::StatusCode::OK, Json(body))
                }),
            )
            .route(
                "/2.0/repositories/{workspace}",
                get(|headers: HeaderMap, Path(workspace): Path<String>| async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                    if !auth.starts_with("Basic ") || workspace != "acme-ws" {
                        return (axum::http::StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" })));
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({
                            "values": [
                                {
                                    "uuid": "{repo-1}",
                                    "name": "bb-app",
                                    "slug": "bb-app",
                                    "links": { "html": { "href": "https://bitbucket.org/acme-ws/bb-app" } },
                                    "workspace": { "slug": "acme-ws" }
                                }
                            ]
                        })),
                    )
                }),
            )
            .route(
                "/2.0/repositories/{workspace}/{repo}/refs/branches",
                get(|headers: HeaderMap, Path((workspace, repo)): Path<(String, String)>| async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                    if !auth.starts_with("Basic ") || workspace != "acme-ws" || repo != "bb-app" {
                        return (axum::http::StatusCode::NOT_FOUND, Json(json!({ "values": [] })));
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({
                            "values": [
                                { "name": "main", "target": { "hash": "bb-sha-1" } }
                            ]
                        })),
                    )
                }),
            )
            .route(
                "/2.0/repositories/evil-origin",
                get(|| async {
                    Json(json!({
                        "values": [],
                        "next": "http://169.254.169.254/latest/meta-data/"
                    }))
                }),
            );

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let mock_addr = mock_listener.local_addr().expect("mock addr");
        let mock_base = format!("http://{mock_addr}");
        let mock_handle = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        // 1. SSRF rejection on gitlab.create
        for bad_url in [
            "http://169.254.169.254",
            "http://100.100.100.200",
            "http://[64:ff9b::169.254.169.254]",
            "http://2852039166",
        ] {
            let r = trpc_mutate(
                &server,
                &owner_a,
                "gitlab.create",
                json!({
                    "authId": "auth-1",
                    "name": "Bad GitLab",
                    "gitlabUrl": bad_url,
                    "secret": "gl-sec"
                }),
            )
            .await;
            assert_eq!(r.trpc_error_code(), "BAD_REQUEST", "expected SSRF block for {bad_url}: {}", r.text());
        }

        // 2. gitlab.create with valid local mock URL encrypts secret in DB
        let gl_create = trpc_mutate(
            &server,
            &owner_a,
            "gitlab.create",
            json!({
                "authId": "auth-1",
                "name": "Local GitLab",
                "gitlabUrl": &mock_base,
                "applicationId": "gl-app-id",
                "secret": "gl-secret-plain",
                "groupName": "team-x"
            }),
        )
        .await;
        assert_eq!(gl_create.status, 200, "body: {}", gl_create.text());
        assert!(!gl_create.text().contains("gl-secret-plain"));

        let gl_row = sqlx::query(
            r#"SELECT "gitlabId", "gitProviderId", "secret" FROM "gitlab" LIMIT 1"#,
        )
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch gitlab row");
        let gl_id: String = gl_row.get("gitlabId");
        let gl_gp_id: String = gl_row.get("gitProviderId");
        let stored_gl_secret: String = gl_row.get("secret");
        assert!(stored_gl_secret.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&stored_gl_secret).unwrap(), "gl-secret-plain");

        // Seed encrypted access_token & refresh_token (far future expiry so no refresh needed)
        let enc_access = server.services.cipher.encrypt("gl-access-plain").unwrap();
        let enc_refresh = server.services.cipher.encrypt("gl-refresh-plain").unwrap();
        let far_future = (Utc::now().timestamp() + 3600) as i32;
        sqlx::query(
            r#"UPDATE "gitlab" SET "access_token" = $1, "refresh_token" = $2, "expires_at" = $3 WHERE "gitlabId" = $4"#,
        )
        .bind(&enc_access)
        .bind(&enc_refresh)
        .bind(far_future)
        .bind(&gl_id)
        .execute(&server.services.pool)
        .await
        .expect("update gitlab tokens");

        // Share provider so we can test shared non-owner member CANNOT call update
        sqlx::query(
            r#"UPDATE "git_provider" SET "sharedWithOrganization" = true, "excludedRepositories" = $1::jsonb WHERE "gitProviderId" = $2"#,
        )
        .bind(json!([{ "id": "12", "name": "team-x/excluded-repo" }]).to_string())
        .bind(&gl_gp_id)
        .execute(&server.services.pool)
        .await
        .expect("share gitlab provider");

        // 3. GitLab secret redaction
        let gl_one = trpc_query(&server, &owner_a, "gitlab.one", json!({ "gitlabId": &gl_id })).await;
        assert_eq!(gl_one.status, 200);
        for forbidden in ["gl-secret-plain", "gl-access-plain", "gl-refresh-plain", ENCRYPTION_PREFIX] {
            assert!(!gl_one.text().contains(forbidden), "leaked {forbidden} in gitlab.one");
        }
        assert!(gl_one.trpc_data()["secret"].is_null());
        assert!(gl_one.trpc_data()["accessToken"].is_null());
        assert!(gl_one.trpc_data()["refreshToken"].is_null());

        let gl_list = trpc_query(&server, &owner_a, "gitlab.gitlabProviders", json!({})).await;
        assert_eq!(gl_list.status, 200);
        assert_eq!(gl_list.trpc_data().as_array().unwrap().len(), 1);
        assert!(!gl_list.text().contains(ENCRYPTION_PREFIX));

        // 4. GitLab repos (group filtered + excludedRepositories filtered), branches, testConnection
        let gl_repos = trpc_query(&server, &owner_a, "gitlab.getGitlabRepositories", json!({ "gitlabId": &gl_id })).await;
        assert_eq!(gl_repos.status, 200, "body: {}", gl_repos.text());
        let repos_arr = gl_repos.trpc_data();
        assert_eq!(repos_arr.as_array().unwrap().len(), 1);
        assert_eq!(repos_arr[0]["id"], 11);
        assert_eq!(repos_arr[0]["name"], "beta");

        let gl_branches = trpc_query(
            &server,
            &owner_a,
            "gitlab.getGitlabBranches",
            json!({ "gitlabId": &gl_id, "id": 11, "owner": "team-x", "repo": "beta" }),
        )
        .await;
        assert_eq!(gl_branches.status, 200, "body: {}", gl_branches.text());
        assert_eq!(gl_branches.trpc_data().as_array().unwrap().len(), 2);

        let gl_test = trpc_mutate(
            &server,
            &owner_a,
            "gitlab.testConnection",
            json!({ "gitlabId": &gl_id, "groupName": "team-x" }),
        )
        .await;
        assert_eq!(gl_test.status, 200, "body: {}", gl_test.text());
        assert_eq!(gl_test.trpc_data(), json!("Found 2 repositories"));

        // 4b. Regression: expired GitLab token refreshes during getGitlabBranches and persists encrypted tokens
        let expired_at = (Utc::now().timestamp() - 120) as i32;
        sqlx::query(
            r#"UPDATE "gitlab" SET "expires_at" = $1 WHERE "gitlabId" = $2"#,
        )
        .bind(expired_at)
        .bind(&gl_id)
        .execute(&server.services.pool)
        .await
        .expect("expire gitlab token");

        let gl_branches_refreshed = trpc_query(
            &server,
            &owner_a,
            "gitlab.getGitlabBranches",
            json!({ "gitlabId": &gl_id, "id": 11, "owner": "team-x", "repo": "beta" }),
        )
        .await;
        assert_eq!(
            gl_branches_refreshed.status, 200,
            "body: {}",
            gl_branches_refreshed.text()
        );
        assert_eq!(gl_branches_refreshed.trpc_data().as_array().unwrap().len(), 2);

        let refreshed_row = sqlx::query(
            r#"SELECT "access_token", "refresh_token", "expires_at" FROM "gitlab" WHERE "gitlabId" = $1"#,
        )
        .bind(&gl_id)
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch refreshed gitlab row");
        let stored_access_ref: String = refreshed_row.get("access_token");
        let stored_refresh_ref: String = refreshed_row.get("refresh_token");
        let stored_exp_ref: i32 = refreshed_row.get("expires_at");
        assert!(stored_access_ref.starts_with(ENCRYPTION_PREFIX));
        assert!(stored_refresh_ref.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(
            server.services.cipher.decrypt(&stored_access_ref).unwrap(),
            "gl-access-refreshed"
        );
        assert_eq!(
            server.services.cipher.decrypt(&stored_refresh_ref).unwrap(),
            "gl-refresh-refreshed"
        );
        assert!(stored_exp_ref > Utc::now().timestamp() as i32);

        // 5. GitLab cross-org NOT_FOUND + shared member FORBIDDEN on update + SSRF on update
        let gl_cross = trpc_query(&server, &owner_b, "gitlab.one", json!({ "gitlabId": &gl_id })).await;
        assert_eq!(gl_cross.trpc_error_code(), "NOT_FOUND");
        let gl_cross_upd = trpc_mutate(
            &server,
            &owner_b,
            "gitlab.update",
            json!({ "gitlabId": &gl_id, "gitProviderId": &gl_gp_id, "name": "Evil", "gitlabUrl": &mock_base }),
        )
        .await;
        assert_eq!(gl_cross_upd.trpc_error_code(), "NOT_FOUND");
        let gl_mem_upd = trpc_mutate(
            &server,
            &shared_member,
            "gitlab.update",
            json!({ "gitlabId": &gl_id, "gitProviderId": &gl_gp_id, "name": "Hijack", "gitlabUrl": &mock_base, "secret": "evil" }),
        )
        .await;
        assert_eq!(gl_mem_upd.trpc_error_code(), "FORBIDDEN");
        let gl_ssrf_upd = trpc_mutate(
            &server,
            &owner_a,
            "gitlab.update",
            json!({ "gitlabId": &gl_id, "gitProviderId": &gl_gp_id, "name": "SSRF", "gitlabUrl": "http://169.254.169.254" }),
        )
        .await;
        assert_eq!(gl_ssrf_upd.trpc_error_code(), "BAD_REQUEST");

        // 6. Bitbucket create encrypts secrets in DB
        let bb_create = trpc_mutate(
            &server,
            &owner_a,
            "bitbucket.create",
            json!({
                "authId": "auth-1",
                "name": "Acme Bitbucket",
                "bitbucketUsername": "acme-user",
                "bitbucketEmail": "dev@acme.example",
                "bitbucketWorkspaceName": "acme-ws",
                "apiToken": "bb-api-token-plain",
                "appPassword": "bb-app-password-plain"
            }),
        )
        .await;
        assert_eq!(bb_create.status, 200, "body: {}", bb_create.text());
        assert!(!bb_create.text().contains("bb-api-token-plain"));
        assert!(!bb_create.text().contains("bb-app-password-plain"));

        let bb_row = sqlx::query(
            r#"SELECT "bitbucketId", "gitProviderId", "apiToken", "appPassword" FROM "bitbucket" LIMIT 1"#,
        )
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch bitbucket row");
        let bb_id: String = bb_row.get("bitbucketId");
        let bb_gp_id: String = bb_row.get("gitProviderId");
        let stored_api_tok: String = bb_row.get("apiToken");
        let stored_app_pw: String = bb_row.get("appPassword");
        assert!(stored_api_tok.starts_with(ENCRYPTION_PREFIX));
        assert!(stored_app_pw.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&stored_api_tok).unwrap(), "bb-api-token-plain");
        assert_eq!(server.services.cipher.decrypt(&stored_app_pw).unwrap(), "bb-app-password-plain");

        sqlx::query(
            r#"UPDATE "git_provider" SET "sharedWithOrganization" = true WHERE "gitProviderId" = $1"#,
        )
        .bind(&bb_gp_id)
        .execute(&server.services.pool)
        .await
        .expect("share bitbucket provider");

        // 7. Bitbucket secret redaction + gitProvider.getAll reports bitbucket.isConfigured = true
        let bb_one = trpc_query(&server, &owner_a, "bitbucket.one", json!({ "bitbucketId": &bb_id })).await;
        assert_eq!(bb_one.status, 200);
        for forbidden in ["bb-api-token-plain", "bb-app-password-plain", ENCRYPTION_PREFIX] {
            assert!(!bb_one.text().contains(forbidden), "leaked {forbidden} in bitbucket.one");
        }
        assert!(bb_one.trpc_data()["apiToken"].is_null());
        assert!(bb_one.trpc_data()["appPassword"].is_null());

        let bb_list = trpc_query(&server, &owner_a, "bitbucket.bitbucketProviders", json!({})).await;
        assert_eq!(bb_list.status, 200);
        assert_eq!(bb_list.trpc_data().as_array().unwrap().len(), 1);
        assert!(!bb_list.text().contains(ENCRYPTION_PREFIX));

        let gp_all = trpc_query(&server, &owner_a, "gitProvider.getAll", json!({})).await;
        assert_eq!(gp_all.status, 200);
        assert!(!gp_all.text().contains(ENCRYPTION_PREFIX));
        let bb_entry = gp_all
            .trpc_data()
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["gitProviderId"] == bb_gp_id)
            .cloned()
            .expect("bitbucket entry in gitProvider.getAll");
        assert_eq!(bb_entry["bitbucket"]["isConfigured"], true);

        // 8. Bitbucket cross-org NOT_FOUND + shared member FORBIDDEN on update + owner update redacts secrets
        let bb_cross = trpc_query(&server, &owner_b, "bitbucket.one", json!({ "bitbucketId": &bb_id })).await;
        assert_eq!(bb_cross.trpc_error_code(), "NOT_FOUND");
        let bb_mem_upd = trpc_mutate(
            &server,
            &shared_member,
            "bitbucket.update",
            json!({ "bitbucketId": &bb_id, "name": "Hijack", "apiToken": "evil" }),
        )
        .await;
        assert_eq!(bb_mem_upd.trpc_error_code(), "FORBIDDEN");

        let bb_owner_upd = trpc_mutate(
            &server,
            &owner_a,
            "bitbucket.update",
            json!({
                "bitbucketId": &bb_id,
                "name": "Acme Bitbucket Updated",
                "apiToken": "bb-api-token-updated"
            }),
        )
        .await;
        assert_eq!(bb_owner_upd.status, 200, "body: {}", bb_owner_upd.text());
        assert!(!bb_owner_upd.text().contains("bb-api-token-updated"));
        assert!(!bb_owner_upd.text().contains(ENCRYPTION_PREFIX));
        assert!(bb_owner_upd.trpc_data()["apiToken"].is_null());

        // 9. Bitbucket mock HTTP server repo/branch fetch + pagination origin check
        let bb_repos = fetch_bitbucket_repositories_with_base(&server.services, &bb_id, &mock_base, true)
            .await
            .expect("fetch bb repos");
        assert_eq!(bb_repos.len(), 1);
        assert_eq!(bb_repos[0]["uuid"], "{repo-1}");
        assert_eq!(bb_repos[0]["slug"], "bb-app");

        let bb_branches = fetch_bitbucket_branches_with_base(&server.services, &bb_id, "acme-ws", "bb-app", &mock_base, true)
            .await
            .expect("fetch bb branches");
        assert_eq!(bb_branches.len(), 1);
        assert_eq!(bb_branches[0]["name"], "main");
        assert_eq!(bb_branches[0]["commit"]["sha"], "bb-sha-1");

        // Pagination `next` pointing to metadata IP must be rejected
        sqlx::query(
            r#"UPDATE "bitbucket" SET "bitbucketWorkspaceName" = 'evil-origin' WHERE "bitbucketId" = $1"#,
        )
        .bind(&bb_id)
        .execute(&server.services.pool)
        .await
        .expect("set evil workspace");
        let evil_err = fetch_bitbucket_repositories_with_base(&server.services, &bb_id, &mock_base, true)
            .await
            .expect_err("evil pagination origin must fail");
        assert_eq!(evil_err.code, dogploy_trpc::TrpcErrorCode::BadRequest);

        mock_handle.abort();
        server.handle.abort();
        let pool = server.services.pool.clone();
        teardown_temp_db(&admin_url, &db_name, pool).await;
    }

    #[tokio::test]
    async fn gitea_and_azure_devops_ssrf_encryption_redaction_rbac_and_mock_http() {
        let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok().filter(|s| !s.is_empty()) else {
            eprintln!("skipping test: TEST_DATABASE_URL not set");
            return;
        };

        let (db_name, pool) = setup_temp_db(&admin_url).await;
        let server = spawn_server(pool).await;

        let owner_a = seed_user_and_session(&server, "gt-owner-a", "gt-org-a", "owner", true, &[]).await;
        let shared_member = seed_user_and_session(&server, "gt-member-a", "gt-org-a", "member", true, &[]).await;
        let owner_b = seed_user_and_session(&server, "gt-owner-b", "gt-org-b", "owner", true, &[]).await;

        // Spin up local mock HTTP server serving both Gitea and Azure DevOps endpoints
        let mock_app = axum::Router::new()
            .route(
                "/api/v1/user/repos",
                axum::routing::get(|| async {
                    axum::Json(json!([
                        {
                            "id": 101,
                            "name": "gitea-alpha",
                            "full_name": "acme/gitea-alpha",
                            "owner": { "login": "acme" }
                        },
                        {
                            "id": 102,
                            "name": "gitea-beta",
                            "full_name": "acme/gitea-beta",
                            "owner": { "login": "acme" }
                        }
                    ]))
                }),
            )
            .route(
                "/api/v1/repos/acme/gitea-beta/branches",
                axum::routing::get(|| async {
                    axum::Json(json!([
                        { "name": "main", "commit": { "id": "gt-sha-1" } },
                        { "name": "dev", "commit": { "id": "gt-sha-2" } }
                    ]))
                }),
            )
            .route(
                "/login/oauth/access_token",
                axum::routing::post(|| async {
                    axum::Json(json!({
                        "access_token": "gt-access-refreshed",
                        "refresh_token": "gt-refresh-refreshed",
                        "expires_in": 3600
                    }))
                }),
            )
            .route(
                "/acme-org/_apis/git/repositories",
                axum::routing::get(|headers: axum::http::HeaderMap| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth.contains("OmJhZC1wYXQ=") {
                        // ":bad-pat" -> Azure returns HTTP 203 for invalid PAT
                        return (
                            axum::http::StatusCode::NON_AUTHORITATIVE_INFORMATION,
                            "Sign in",
                        )
                            .into_response();
                    }
                    axum::Json(json!({
                        "value": [
                            {
                                "id": "az-repo-1",
                                "name": "web-app",
                                "project": { "name": "CoreProject" }
                            },
                            {
                                "id": "az-repo-2",
                                "name": "api-svc",
                                "project": { "name": "CoreProject" }
                            }
                        ]
                    }))
                    .into_response()
                }),
            )
            .route(
                "/acme-org/CoreProject/_apis/git/repositories/web-app/refs",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "value": [
                            { "name": "refs/heads/main", "objectId": "az-sha-1" },
                            { "name": "refs/heads/release", "objectId": "az-sha-2" }
                        ]
                    }))
                }),
            );

        use axum::response::IntoResponse as _;

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let mock_addr = mock_listener.local_addr().expect("mock addr");
        let mock_base = format!("http://{mock_addr}");
        let mock_handle = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        // 1. SSRF rejection on giteaUrl and azureDevops organizationUrl
        let ssrf_targets = [
            "http://169.254.169.254",
            "http://100.100.100.200",
            "http://[64:ff9b::169.254.169.254]",
            "http://2852039166",
        ];
        for bad_url in ssrf_targets {
            let gt_res = trpc_mutate(
                &server,
                &owner_a,
                "gitea.create",
                json!({
                    "name": "Evil Gitea",
                    "giteaUrl": bad_url,
                    "clientId": "cid",
                    "clientSecret": "csec"
                }),
            )
            .await;
            assert_eq!(gt_res.trpc_error_code(), "BAD_REQUEST", "gitea SSRF {bad_url}");

            let az_res = trpc_mutate(
                &server,
                &owner_a,
                "azureDevops.create",
                json!({
                    "name": "Evil Azure",
                    "organizationUrl": bad_url,
                    "personalAccessToken": "pat"
                }),
            )
            .await;
            assert_eq!(az_res.trpc_error_code(), "BAD_REQUEST", "azure SSRF {bad_url}");
        }

        // 2. Gitea create encrypts secrets in DB and never returns them
        let future_exp = (Utc::now().timestamp() + 3600) as i32;
        let gt_create = trpc_mutate(
            &server,
            &owner_a,
            "gitea.create",
            json!({
                "name": "Acme Gitea",
                "giteaUrl": &mock_base,
                "clientId": "gt-client-id",
                "clientSecret": "gt-client-secret-plain",
                "accessToken": "gt-access-plain",
                "refreshToken": "gt-refresh-plain",
                "expiresAt": future_exp
            }),
        )
        .await;
        assert_eq!(gt_create.status, 200, "body: {}", gt_create.text());
        for forbidden in [
            "gt-client-secret-plain",
            "gt-access-plain",
            "gt-refresh-plain",
            ENCRYPTION_PREFIX,
        ] {
            assert!(!gt_create.text().contains(forbidden), "leaked {forbidden} in gitea.create");
        }
        let gt_id = gt_create.trpc_data()["giteaId"].as_str().unwrap().to_owned();

        let gt_row = sqlx::query(
            r#"SELECT "gitProviderId", "client_secret", "access_token", "refresh_token" FROM "gitea" WHERE "giteaId" = $1"#,
        )
        .bind(&gt_id)
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch gitea row");
        let gt_gp_id: String = gt_row.get("gitProviderId");
        let stored_cs: String = gt_row.get("client_secret");
        let stored_at: String = gt_row.get("access_token");
        let stored_rt: String = gt_row.get("refresh_token");
        assert!(stored_cs.starts_with(ENCRYPTION_PREFIX));
        assert!(stored_at.starts_with(ENCRYPTION_PREFIX));
        assert!(stored_rt.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&stored_cs).unwrap(), "gt-client-secret-plain");
        assert_eq!(server.services.cipher.decrypt(&stored_at).unwrap(), "gt-access-plain");
        assert_eq!(server.services.cipher.decrypt(&stored_rt).unwrap(), "gt-refresh-plain");

        // Share Gitea provider and exclude repo 101
        sqlx::query(
            r#"UPDATE "git_provider" SET "sharedWithOrganization" = true, "excludedRepositories" = $1::jsonb WHERE "gitProviderId" = $2"#,
        )
        .bind(json!([{ "id": "101", "name": "acme/gitea-alpha" }]).to_string())
        .bind(&gt_gp_id)
        .execute(&server.services.pool)
        .await
        .expect("share & exclude gitea provider");

        // 3. Gitea secret redaction on one, giteaProviders, getGiteaUrl
        let gt_one = trpc_query(&server, &owner_a, "gitea.one", json!({ "giteaId": &gt_id })).await;
        assert_eq!(gt_one.status, 200);
        for forbidden in [
            "gt-client-secret-plain",
            "gt-access-plain",
            "gt-refresh-plain",
            ENCRYPTION_PREFIX,
        ] {
            assert!(!gt_one.text().contains(forbidden), "leaked {forbidden} in gitea.one");
        }
        assert!(gt_one.trpc_data()["clientSecret"].is_null());
        assert!(gt_one.trpc_data()["accessToken"].is_null());
        assert!(gt_one.trpc_data()["refreshToken"].is_null());

        let gt_list = trpc_query(&server, &owner_a, "gitea.giteaProviders", json!({})).await;
        assert_eq!(gt_list.status, 200);
        assert_eq!(gt_list.trpc_data().as_array().unwrap().len(), 1);
        assert!(!gt_list.text().contains(ENCRYPTION_PREFIX));

        let gt_url = trpc_query(&server, &owner_a, "gitea.getGiteaUrl", json!({ "giteaId": &gt_id })).await;
        assert_eq!(gt_url.status, 200);
        assert_eq!(gt_url.trpc_data(), json!(mock_base));

        // 4. Gitea repos (excludedRepositories filtered), branches, testConnection
        let gt_repos = trpc_query(
            &server,
            &owner_a,
            "gitea.getGiteaRepositories",
            json!({ "giteaId": &gt_id }),
        )
        .await;
        assert_eq!(gt_repos.status, 200, "body: {}", gt_repos.text());
        let gt_repos_arr = gt_repos.trpc_data();
        assert_eq!(gt_repos_arr.as_array().unwrap().len(), 1);
        assert_eq!(gt_repos_arr[0]["id"], 102);
        assert_eq!(gt_repos_arr[0]["name"], "gitea-beta");

        let gt_branches = trpc_query(
            &server,
            &owner_a,
            "gitea.getGiteaBranches",
            json!({ "giteaId": &gt_id, "owner": "acme", "repositoryName": "gitea-beta" }),
        )
        .await;
        assert_eq!(gt_branches.status, 200, "body: {}", gt_branches.text());
        assert_eq!(gt_branches.trpc_data().as_array().unwrap().len(), 2);
        assert_eq!(gt_branches.trpc_data()[0]["name"], "main");
        assert_eq!(gt_branches.trpc_data()[0]["commit"]["id"], "gt-sha-1");

        let gt_test = trpc_mutate(
            &server,
            &owner_a,
            "gitea.testConnection",
            json!({ "giteaId": &gt_id }),
        )
        .await;
        assert_eq!(gt_test.status, 200, "body: {}", gt_test.text());
        assert_eq!(gt_test.trpc_data(), json!("Found 2 repositories"));

        // 4b. Expired Gitea token refreshes during getGiteaBranches and persists encrypted tokens
        let expired_at = (Utc::now().timestamp() - 120) as i32;
        sqlx::query(r#"UPDATE "gitea" SET "expires_at" = $1 WHERE "giteaId" = $2"#)
            .bind(expired_at)
            .bind(&gt_id)
            .execute(&server.services.pool)
            .await
            .expect("expire gitea token");

        let gt_branches_ref = trpc_query(
            &server,
            &owner_a,
            "gitea.getGiteaBranches",
            json!({ "giteaId": &gt_id, "owner": "acme", "repositoryName": "gitea-beta" }),
        )
        .await;
        assert_eq!(gt_branches_ref.status, 200, "body: {}", gt_branches_ref.text());

        let refreshed_gt = sqlx::query(
            r#"SELECT "access_token", "refresh_token", "expires_at" FROM "gitea" WHERE "giteaId" = $1"#,
        )
        .bind(&gt_id)
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch refreshed gitea");
        let new_at: String = refreshed_gt.get("access_token");
        let new_rt: String = refreshed_gt.get("refresh_token");
        let new_exp: i32 = refreshed_gt.get("expires_at");
        assert!(new_at.starts_with(ENCRYPTION_PREFIX));
        assert!(new_rt.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&new_at).unwrap(), "gt-access-refreshed");
        assert_eq!(server.services.cipher.decrypt(&new_rt).unwrap(), "gt-refresh-refreshed");
        assert!(new_exp > Utc::now().timestamp() as i32);

        // 5. Gitea cross-org NOT_FOUND + shared member FORBIDDEN on update + SSRF on update
        assert_eq!(
            trpc_query(&server, &owner_b, "gitea.one", json!({ "giteaId": &gt_id }))
                .await
                .trpc_error_code(),
            "NOT_FOUND"
        );
        assert_eq!(
            trpc_query(&server, &owner_b, "gitea.getGiteaUrl", json!({ "giteaId": &gt_id }))
                .await
                .trpc_error_code(),
            "NOT_FOUND"
        );
        assert_eq!(
            trpc_mutate(
                &server,
                &owner_b,
                "gitea.update",
                json!({ "giteaId": &gt_id, "name": "Evil", "giteaUrl": &mock_base }),
            )
            .await
            .trpc_error_code(),
            "NOT_FOUND"
        );
        assert_eq!(
            trpc_mutate(
                &server,
                &shared_member,
                "gitea.update",
                json!({ "giteaId": &gt_id, "name": "Hijack", "giteaUrl": &mock_base, "clientSecret": "evil" }),
            )
            .await
            .trpc_error_code(),
            "FORBIDDEN"
        );
        assert_eq!(
            trpc_mutate(
                &server,
                &owner_a,
                "gitea.update",
                json!({ "giteaId": &gt_id, "name": "SSRF", "giteaUrl": "http://169.254.169.254" }),
            )
            .await
            .trpc_error_code(),
            "BAD_REQUEST"
        );

        // 6. Azure DevOps create encrypts PAT in DB
        let az_org_url = format!("{mock_base}/acme-org");
        let az_create = trpc_mutate(
            &server,
            &owner_a,
            "azureDevops.create",
            json!({
                "name": "Acme Azure",
                "organizationUrl": &az_org_url,
                "personalAccessToken": "az-pat-plain"
            }),
        )
        .await;
        assert_eq!(az_create.status, 200, "body: {}", az_create.text());
        assert!(!az_create.text().contains("az-pat-plain"));

        let az_row = sqlx::query(
            r#"SELECT "azureDevopsId", "gitProviderId", "personalAccessToken" FROM "azure_devops" LIMIT 1"#,
        )
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch azure row");
        let az_id: String = az_row.get("azureDevopsId");
        let az_gp_id: String = az_row.get("gitProviderId");
        let stored_pat: String = az_row.get("personalAccessToken");
        assert!(stored_pat.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&stored_pat).unwrap(), "az-pat-plain");

        sqlx::query(
            r#"UPDATE "git_provider" SET "sharedWithOrganization" = true WHERE "gitProviderId" = $1"#,
        )
        .bind(&az_gp_id)
        .execute(&server.services.pool)
        .await
        .expect("share azure provider");

        // 7. Azure DevOps secret redaction on one, azureDevopsProviders, gitProvider.getAll
        let az_one = trpc_query(&server, &owner_a, "azureDevops.one", json!({ "azureDevopsId": &az_id })).await;
        assert_eq!(az_one.status, 200);
        for forbidden in ["az-pat-plain", ENCRYPTION_PREFIX, "personalAccessToken"] {
            assert!(!az_one.text().contains(forbidden), "leaked {forbidden} in azureDevops.one");
        }

        let az_list = trpc_query(&server, &owner_a, "azureDevops.azureDevopsProviders", json!({})).await;
        assert_eq!(az_list.status, 200);
        assert_eq!(az_list.trpc_data().as_array().unwrap().len(), 1);
        assert!(!az_list.text().contains(ENCRYPTION_PREFIX));

        let gp_all = trpc_query(&server, &owner_a, "gitProvider.getAll", json!({})).await;
        assert_eq!(gp_all.status, 200);
        assert!(!gp_all.text().contains(ENCRYPTION_PREFIX));
        assert!(!gp_all.text().contains("az-pat-plain"));
        assert!(!gp_all.text().contains("gt-client-secret-plain"));

        // 8. Azure DevOps repos, branches, testConnection (valid + HTTP 203 invalid PAT)
        let az_repos = trpc_query(
            &server,
            &owner_a,
            "azureDevops.getRepositories",
            json!({ "azureDevopsId": &az_id }),
        )
        .await;
        assert_eq!(az_repos.status, 200, "body: {}", az_repos.text());
        assert_eq!(az_repos.trpc_data().as_array().unwrap().len(), 2);
        assert_eq!(az_repos.trpc_data()[0]["project"], "CoreProject");

        let az_branches = trpc_query(
            &server,
            &owner_a,
            "azureDevops.getBranches",
            json!({ "azureDevopsId": &az_id, "project": "CoreProject", "repository": "web-app" }),
        )
        .await;
        assert_eq!(az_branches.status, 200, "body: {}", az_branches.text());
        assert_eq!(az_branches.trpc_data().as_array().unwrap().len(), 2);
        assert_eq!(az_branches.trpc_data()[0]["name"], "main");
        assert_eq!(az_branches.trpc_data()[0]["commit"]["id"], "az-sha-1");

        let az_test_ok = trpc_mutate(
            &server,
            &owner_a,
            "azureDevops.testConnection",
            json!({ "azureDevopsId": &az_id, "organizationUrl": &az_org_url }),
        )
        .await;
        assert_eq!(az_test_ok.status, 200, "body: {}", az_test_ok.text());
        assert_eq!(az_test_ok.trpc_data(), json!("Found 2 repositories"));

        let az_test_203 = trpc_mutate(
            &server,
            &owner_a,
            "azureDevops.testConnection",
            json!({ "organizationUrl": &az_org_url, "personalAccessToken": "bad-pat" }),
        )
        .await;
        assert_eq!(az_test_203.trpc_error_code(), "BAD_REQUEST");

        // 9. Azure DevOps cross-org NOT_FOUND + shared member FORBIDDEN on update + owner update
        assert_eq!(
            trpc_query(&server, &owner_b, "azureDevops.one", json!({ "azureDevopsId": &az_id }))
                .await
                .trpc_error_code(),
            "NOT_FOUND"
        );
        assert_eq!(
            trpc_mutate(
                &server,
                &shared_member,
                "azureDevops.update",
                json!({ "azureDevopsId": &az_id, "name": "Hijack", "organizationUrl": &az_org_url, "personalAccessToken": "evil" }),
            )
            .await
            .trpc_error_code(),
            "FORBIDDEN"
        );
        let az_upd = trpc_mutate(
            &server,
            &owner_a,
            "azureDevops.update",
            json!({
                "azureDevopsId": &az_id,
                "name": "Acme Azure Updated",
                "organizationUrl": &az_org_url,
                "personalAccessToken": "az-pat-updated"
            }),
        )
        .await;
        assert_eq!(az_upd.status, 200, "body: {}", az_upd.text());
        let updated_pat: String = sqlx::query_scalar(
            r#"SELECT "personalAccessToken" FROM "azure_devops" WHERE "azureDevopsId" = $1"#,
        )
        .bind(&az_id)
        .fetch_one(&server.services.pool)
        .await
        .expect("fetch updated pat");
        assert!(updated_pat.starts_with(ENCRYPTION_PREFIX));
        assert_eq!(server.services.cipher.decrypt(&updated_pat).unwrap(), "az-pat-updated");

        mock_handle.abort();
        server.handle.abort();
        let pool = server.services.pool.clone();
        teardown_temp_db(&admin_url, &db_name, pool).await;
    }
}
