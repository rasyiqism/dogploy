use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::http::{header, HeaderMap, HeaderValue};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use dogploy_auth::{
    auth_router, hash_password, resolve_session, sign_session_token, verify_password,
    verify_signed_cookie, AuthError, AuthState, SESSION_COOKIE_NAME,
};
use dogploy_crypto::HARDCODED_LEGACY_SECRET;
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "unit-test-secret-do-not-use-in-production-9f8e7d6c";
const TEST_PASSWORD: &str = "Str0ng!Pass#2026";

fn test_database_url() -> Option<String> {
    std::env::var("TEST_DATABASE_URL").ok().filter(|v| !v.is_empty())
}

static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn setup_migrated_pool(
    schema_tag: &str,
) -> Option<(PgPool, tokio::sync::MutexGuard<'static, ()>)> {
    let base_url = test_database_url()?;
    let guard = DB_LOCK.lock().await;
    let mut cfg = DbConfig::new(base_url);
    cfg.max_connections = 5;
    cfg.min_connections = 1;
    let pool = connect_pool(&cfg).await.expect("connect to test postgres");

    let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../migrations-upstream");
    let migrations = load_journal_migrations(&migrations_dir).expect("load upstream migrations");
    apply_migrations(&pool, &migrations, false)
        .await
        .expect("apply upstream migrations");

    // Clean auth tables in dependency order so each test runs isolated.
    sqlx::query(
        r#"TRUNCATE TABLE "session", "account", "apikey", "member", "organization", "webServerSettings", "user" CASCADE"#,
    )
    .execute(&pool)
    .await
    .unwrap_or_else(|e| panic!("failed to truncate tables for {schema_tag}: {e}"));

    Some((pool, guard))
}

fn find_token_with_b64_specials(secret: &str) -> (String, String) {
    for i in 0..10_000 {
        let candidate = format!("tok-{i}");
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key valid");
        mac.update(candidate.as_bytes());
        let sig_b64 = STANDARD.encode(mac.finalize().into_bytes());
        if sig_b64.contains('+') && sig_b64.contains('/') && sig_b64.ends_with('=') {
            return (candidate, sig_b64);
        }
    }
    panic!("did not find token whose HMAC-SHA256 base64 contains '+', '/', and '='");
}

fn percent_encode_cookie(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {}", self.body))
    }
}

async fn send_request_with_options(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    extra_headers: &[(&str, &str)],
    json_body: Option<Value>,
    with_connect_info: bool,
) -> HttpResponse {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let router = app.clone();
    let server = tokio::spawn(async move {
        if with_connect_info {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        } else {
            let _ = axum::serve(listener, router).await;
        }
    });

    let body_str = json_body.map(|v| v.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_str.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    server.abort();

    let text = String::from_utf8(raw).expect("utf8 http response");
    let (head, body) = text.split_once("\r\n\r\n").expect("http delimiter");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();

    HttpResponse {
        status,
        headers,
        body: body.to_string(),
    }
}

async fn send_request(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    json_body: Option<Value>,
) -> HttpResponse {
    send_request_with_options(app, method, path, cookie, &[], json_body, false).await
}

fn cookie_pair_from_set_cookie(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string()
}

#[test]
fn test_bcrypt_cost_10_roundtrip_and_wrong_password() {
    let hash = hash_password(TEST_PASSWORD).expect("hash password");
    assert!(
        hash.starts_with("$2b$10$") || hash.starts_with("$2a$10$") || hash.starts_with("$2y$10$"),
        "expected bcrypt cost 10 hash, got prefix: {}",
        &hash[..hash.len().min(10)]
    );
    assert!(verify_password(TEST_PASSWORD, &hash));
    assert!(!verify_password("Wrong!Pass#2026", &hash));
    assert!(!verify_password(TEST_PASSWORD, "not-a-valid-bcrypt-hash"));
}

#[test]
fn test_signed_cookie_roundtrip_and_url_encoded_characters() {
    let (token, expected_sig) = find_token_with_b64_specials(TEST_SECRET);
    let signed = sign_session_token(&token, TEST_SECRET);
    assert_eq!(signed, format!("{token}.{expected_sig}"));
    assert_eq!(expected_sig.len(), 44);
    assert!(expected_sig.ends_with('='));

    let encoded = percent_encode_cookie(&signed);
    assert!(encoded.contains("%2B"));
    assert!(encoded.contains("%2F"));
    assert!(encoded.contains("%3D"));

    assert_eq!(
        verify_signed_cookie(&encoded, TEST_SECRET).as_deref(),
        Some(token.as_str())
    );
    assert_eq!(
        verify_signed_cookie(&signed, TEST_SECRET).as_deref(),
        Some(token.as_str())
    );

    // Tokens containing '.' must split on the last '.' (matching better-call).
    let dotted_token = "part1.part2.part3";
    let dotted_signed = sign_session_token(dotted_token, TEST_SECRET);
    assert_eq!(
        verify_signed_cookie(&percent_encode_cookie(&dotted_signed), TEST_SECRET).as_deref(),
        Some(dotted_token)
    );
}

#[test]
fn test_signed_cookie_tampered_signature_returns_none() {
    let signed = sign_session_token("session-abc-123", TEST_SECRET);
    let (token, sig) = signed.rsplit_once('.').expect("dot separator");
    let first_char = if sig.starts_with('A') { 'B' } else { 'A' };
    let tampered_sig = format!("{token}.{first_char}{}", &sig[1..]);

    assert_eq!(verify_signed_cookie(&tampered_sig, TEST_SECRET), None);
    assert_eq!(
        verify_signed_cookie(&format!("tampered-{token}.{sig}"), TEST_SECRET),
        None
    );
    assert_eq!(verify_signed_cookie(&signed, "different-secret-value"), None);
    assert_eq!(verify_signed_cookie("no-dot-at-all", TEST_SECRET), None);
    assert_eq!(verify_signed_cookie(&format!(".{sig}"), TEST_SECRET), None);
    assert_eq!(verify_signed_cookie("tok.", TEST_SECRET), None);
    assert_eq!(verify_signed_cookie("tok.%ZZbad", TEST_SECRET), None);
    assert_eq!(
        verify_signed_cookie(&signed, HARDCODED_LEGACY_SECRET),
        None
    );
    assert_eq!(verify_signed_cookie(&signed, ""), None);
    assert_eq!(verify_signed_cookie(&signed, "   "), None);
}

#[tokio::test]
async fn test_auth_state_rejects_empty_or_legacy_secret_and_redacts_debug() {
    let pool = PgPool::connect_lazy("postgres://dogploy:pass@127.0.0.1:5432/dogploy")
        .expect("lazy pool");

    assert!(matches!(
        AuthState::new(pool.clone(), "", false),
        Err(AuthError::InsecureSecret)
    ));
    assert!(matches!(
        AuthState::new(pool.clone(), "   ", false),
        Err(AuthError::InsecureSecret)
    ));
    assert!(matches!(
        AuthState::new(pool.clone(), HARDCODED_LEGACY_SECRET, false),
        Err(AuthError::InsecureSecret)
    ));

    let state = AuthState::new(pool, TEST_SECRET, false).expect("valid state");
    let dbg = format!("{state:?}");
    assert!(!dbg.contains(TEST_SECRET), "debug output leaked secret: {dbg}");
    assert!(dbg.contains("[REDACTED]"), "debug output missing redaction: {dbg}");
}

#[tokio::test]
async fn test_resolve_session_expired_row_returns_none() {
    let Some((pool, _guard)) = setup_migrated_pool("expired").await else {
        eprintln!("skipping postgres test: TEST_DATABASE_URL not set");
        return;
    };

    let now = Utc::now().naive_utc();
    let user_id = "user-1";
    let org_id = "org-1";
    sqlx::query(
        r#"INSERT INTO "user" ("id", "firstName", "lastName", "createdAt", "created_at", "email", "email_verified", "updated_at", "role", "two_factor_enabled")
           VALUES ($1, 'Alice', 'Admin', $2, $3, 'alice@example.com', true, $3, 'user', true)"#,
    )
    .bind(user_id)
    .bind(Utc::now().to_rfc3339())
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "created_at", "owner_id")
           VALUES ($1, 'Acme', $2, $3)"#,
    )
    .bind(org_id)
    .bind(now)
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
           VALUES ('mem-1', $1, $2, 'owner', $3, true)"#,
    )
    .bind(org_id)
    .bind(user_id)
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert member");

    // Expired session row
    let expired_token = "expired-tok-001";
    sqlx::query(
        r#"INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
           VALUES ('sess-exp', $1, $2, $3, $3, $4, $5)"#,
    )
    .bind(now - Duration::hours(1))
    .bind(expired_token)
    .bind(now - Duration::hours(2))
    .bind(user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert expired session");

    // Valid session row
    let valid_token = "valid-tok-002";
    sqlx::query(
        r#"INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
           VALUES ('sess-ok', $1, $2, $3, $3, $4, $5)"#,
    )
    .bind(now + Duration::hours(2))
    .bind(valid_token)
    .bind(now)
    .bind(user_id)
    .bind(org_id)
    .execute(&pool)
    .await
    .expect("insert valid session");

    let state = AuthState::new(pool.clone(), TEST_SECRET, false).expect("state");

    let mut expired_headers = HeaderMap::new();
    let exp_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        percent_encode_cookie(&state.sign_token(expired_token))
    );
    expired_headers.insert(header::COOKIE, HeaderValue::from_str(&exp_cookie).unwrap());
    assert!(
        resolve_session(&state, &expired_headers)
            .await
            .expect("resolve expired")
            .is_none(),
        "expired session must resolve to None"
    );

    let mut valid_headers = HeaderMap::new();
    let ok_cookie = format!(
        "other=1; {SESSION_COOKIE_NAME}={}",
        percent_encode_cookie(&state.sign_token(valid_token))
    );
    valid_headers.insert(header::COOKIE, HeaderValue::from_str(&ok_cookie).unwrap());
    let resolved = resolve_session(&state, &valid_headers)
        .await
        .expect("resolve valid")
        .expect("valid session");
    assert_eq!(resolved.session_id, "sess-ok");
    assert_eq!(resolved.user_id, user_id);
    assert_eq!(resolved.email, "alice@example.com");
    assert_eq!(resolved.name, "Alice");
    assert_eq!(resolved.role, "owner");
    assert_eq!(resolved.active_organization_id.as_deref(), Some(org_id));
    assert!(resolved.two_factor_enabled);

    // Non-UTF-8 x-api-key must fail closed instead of falling through to a valid session cookie.
    let mut mixed_headers = valid_headers.clone();
    mixed_headers.insert(
        "x-api-key",
        HeaderValue::from_bytes(b"\xff\xfe").expect("non-utf8 header value"),
    );
    assert!(
        resolve_session(&state, &mixed_headers)
            .await
            .expect("resolve non-utf8 x-api-key")
            .is_none(),
        "non-utf8 x-api-key must fail closed and not fall through to cookie auth"
    );

    // x-api-key lookup (SHA-256 base64url no-pad, matching @better-auth/api-key)
    let raw_api_key = "dok_live_test_key_value_123456";
    let key_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(raw_api_key.as_bytes()));
    let expired_api_key = "dok_live_expired_key_999";
    let expired_key_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(expired_api_key.as_bytes()));
    let disabled_api_key = "dok_live_disabled_key_888";
    let disabled_key_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(disabled_api_key.as_bytes()));
    let metadata = json!({ "organizationId": org_id }).to_string();

    sqlx::query(
        r#"INSERT INTO "apikey" ("id", "name", "key", "reference_id", "enabled", "expires_at", "created_at", "updated_at", "metadata")
           VALUES
             ('key-ok', 'ci', $1, $4, true, $5, $6, $6, $7),
             ('key-exp', 'old', $2, $4, true, $8, $6, $6, $7),
             ('key-dis', 'off', $3, $4, false, $5, $6, $6, $7)"#,
    )
    .bind(&key_hash)
    .bind(&expired_key_hash)
    .bind(&disabled_key_hash)
    .bind(user_id)
    .bind(now + Duration::days(1))
    .bind(now)
    .bind(&metadata)
    .bind(now - Duration::minutes(5))
    .execute(&pool)
    .await
    .expect("insert api keys");

    let mut api_headers = HeaderMap::new();
    api_headers.insert("x-api-key", HeaderValue::from_static(raw_api_key));
    let api_session = resolve_session(&state, &api_headers)
        .await
        .expect("resolve api key")
        .expect("valid api key");
    assert_eq!(api_session.session_id, "key-ok");
    assert_eq!(api_session.user_id, user_id);
    assert_eq!(api_session.active_organization_id.as_deref(), Some(org_id));
    assert_eq!(api_session.role, "owner");

    let mut exp_api_headers = HeaderMap::new();
    exp_api_headers.insert("x-api-key", HeaderValue::from_static(expired_api_key));
    assert!(resolve_session(&state, &exp_api_headers)
        .await
        .expect("resolve expired api key")
        .is_none());

    let mut dis_api_headers = HeaderMap::new();
    dis_api_headers.insert("x-api-key", HeaderValue::from_static(disabled_api_key));
    assert!(resolve_session(&state, &dis_api_headers)
        .await
        .expect("resolve disabled api key")
        .is_none());

    // Deactivated user must resolve to None for both cookie and API key
    sqlx::query(r#"UPDATE "user" SET "deactivatedAt" = $1 WHERE "id" = $2"#)
        .bind(now)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("deactivate user");
    assert!(resolve_session(&state, &valid_headers).await.unwrap().is_none());
    assert!(resolve_session(&state, &api_headers).await.unwrap().is_none());
}

#[tokio::test]
async fn test_sign_up_sign_in_get_session_set_active_org_sign_out_roundtrip() {
    let Some((pool, _guard)) = setup_migrated_pool("roundtrip").await else {
        eprintln!("skipping postgres test: TEST_DATABASE_URL not set");
        return;
    };

    let state = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("state"));
    let app = Router::new().nest("/api/auth", auth_router(state));

    // Unauthenticated get-session returns null.
    let res = send_request(&app, "GET", "/api/auth/get-session", None, None).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json(), Value::Null);

    // Weak password rejected on sign-up.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        Some(json!({
            "email": "owner@example.com",
            "password": "weak",
            "name": "Owner",
            "lastName": "One"
        })),
    )
    .await;
    assert_eq!(res.status, 400);

    // First user onboarding succeeds.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        Some(json!({
            "email": "Owner@Example.com",
            "password": TEST_PASSWORD,
            "name": "Owner",
            "lastName": "One"
        })),
    )
    .await;
    assert_eq!(res.status, 200, "sign-up body: {}", res.body);
    let signup_json = res.json();
    let user_id = signup_json["user"]["id"].as_str().expect("user.id").to_string();
    assert_eq!(signup_json["user"]["email"], "owner@example.com");
    assert_eq!(signup_json["user"]["name"], "Owner");

    let set_cookie = res
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("Set-Cookie header on sign-up");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));
    assert!(!set_cookie.contains("Secure"));
    let cookie = cookie_pair_from_set_cookie(set_cookie);

    // Password was stored in account.password with provider_id = 'credential' using bcrypt cost 10.
    let (provider_id, pw_hash): (String, String) = sqlx::query_as(
        r#"SELECT "provider_id", "password" FROM "account" WHERE "user_id" = $1"#,
    )
    .bind(&user_id)
    .fetch_one(&pool)
    .await
    .expect("fetch account");
    assert_eq!(provider_id, "credential");
    assert!(verify_password(TEST_PASSWORD, &pw_hash));

    // Instance owner recorded in webServerSettings.
    let instance_owner: Option<String> =
        sqlx::query_scalar(r#"SELECT "instanceOwnerId" FROM "webServerSettings" LIMIT 1"#)
            .fetch_one(&pool)
            .await
            .expect("fetch webServerSettings");
    assert_eq!(instance_owner.as_deref(), Some(user_id.as_str()));

    // Second registration must be rejected with 403.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        Some(json!({
            "email": "attacker@example.com",
            "password": TEST_PASSWORD,
            "name": "Evil"
        })),
    )
    .await;
    assert_eq!(res.status, 403, "second sign-up body: {}", res.body);

    // get-session returns user and activeOrganizationId.
    let res = send_request(&app, "GET", "/api/auth/get-session", Some(&cookie), None).await;
    assert_eq!(res.status, 200);
    let sess = res.json();
    assert_eq!(sess["user"]["email"], "owner@example.com");
    assert_eq!(sess["user"]["role"], "owner");
    let first_org_id = sess["session"]["activeOrganizationId"]
        .as_str()
        .expect("activeOrganizationId")
        .to_string();

    // Insert a second org and membership, plus an unrelated org.
    let now = Utc::now().naive_utc();
    let second_org_id = "org-second-2";
    let foreign_org_id = "org-foreign-3";
    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
           VALUES ($1, 'Second Org', 'second-org', $3, $4), ($2, 'Foreign Org', 'foreign-org', $3, $4)"#,
    )
    .bind(second_org_id)
    .bind(foreign_org_id)
    .bind(now)
    .bind(&user_id)
    .execute(&pool)
    .await
    .expect("insert extra orgs");

    sqlx::query(
        r#"INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
           VALUES ('mem-second', $1, $2, 'admin', $3, false)"#,
    )
    .bind(second_org_id)
    .bind(&user_id)
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert second membership");

    // organization/list returns only member orgs.
    let res = send_request(&app, "GET", "/api/auth/organization/list", Some(&cookie), None).await;
    assert_eq!(res.status, 200);
    let orgs = res.json();
    let org_ids: Vec<&str> = orgs
        .as_array()
        .expect("array of orgs")
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert!(org_ids.contains(&first_org_id.as_str()));
    assert!(org_ids.contains(&second_org_id));
    assert!(!org_ids.contains(&foreign_org_id));

    // set-active rejects non-member org.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/organization/set-active",
        Some(&cookie),
        Some(json!({ "organizationId": foreign_org_id })),
    )
    .await;
    assert_eq!(res.status, 403);

    // set-active switches active org.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/organization/set-active",
        Some(&cookie),
        Some(json!({ "organizationId": second_org_id })),
    )
    .await;
    assert_eq!(res.status, 200, "set-active body: {}", res.body);
    assert_eq!(res.json()["id"], second_org_id);

    let res = send_request(&app, "GET", "/api/auth/get-session", Some(&cookie), None).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["session"]["activeOrganizationId"], second_org_id);
    assert_eq!(res.json()["user"]["role"], "admin");

    // sign-out clears cookie and invalidates session row.
    let res = send_request(&app, "POST", "/api/auth/sign-out", Some(&cookie), None).await;
    assert_eq!(res.status, 200);
    let cleared = res
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("clear Set-Cookie");
    assert!(cleared.contains("Max-Age=0"));

    let res = send_request(&app, "GET", "/api/auth/get-session", Some(&cookie), None).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json(), Value::Null);

    // sign-in wrong password -> 401.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-in/email",
        None,
        Some(json!({
            "email": "owner@example.com",
            "password": "Wrong!Password1"
        })),
    )
    .await;
    assert_eq!(res.status, 401);

    // sign-in valid password with secure_cookies = true includes Secure attribute.
    let secure_state = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, true).expect("state"));
    let secure_app = Router::new().nest("/api/auth", auth_router(secure_state));
    let res = send_request(
        &secure_app,
        "POST",
        "/api/auth/sign-in/email",
        None,
        Some(json!({
            "email": "owner@example.com",
            "password": TEST_PASSWORD
        })),
    )
    .await;
    assert_eq!(res.status, 200, "sign-in body: {}", res.body);
    let secure_cookie = res
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("secure Set-Cookie");
    assert!(secure_cookie.contains("Secure"));
    assert!(secure_cookie.contains("HttpOnly"));
    assert!(secure_cookie.contains("SameSite=Lax"));

    // enforceSSO blocks password sign-in with 403.
    sqlx::query(r#"UPDATE "webServerSettings" SET "enforceSSO" = true"#)
        .execute(&pool)
        .await
        .expect("enable enforceSSO");
    let res = send_request(
        &secure_app,
        "POST",
        "/api/auth/sign-in/email",
        None,
        Some(json!({
            "email": "owner@example.com",
            "password": TEST_PASSWORD
        })),
    )
    .await;
    assert_eq!(res.status, 403);

    // GET /error responds with structured JSON error.
    let res = send_request(
        &app,
        "GET",
        "/api/auth/error?error=access_denied&error_description=Denied",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, 400);
    assert_eq!(res.json()["error"], "access_denied");
}

#[tokio::test]
async fn test_onboarding_refused_when_user_or_instance_owner_exists() {
    let Some((pool, _guard)) = setup_migrated_pool("onboarding_guard").await else {
        eprintln!("skipping postgres test: TEST_DATABASE_URL not set");
        return;
    };

    let state = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("state"));
    let app = Router::new().nest("/api/auth", auth_router(state));

    let now = Utc::now().naive_utc();
    let existing_user_id = "existing-user-no-owner";
    sqlx::query(
        r#"INSERT INTO "user" ("id", "firstName", "lastName", "createdAt", "created_at", "email", "email_verified", "updated_at", "role")
           VALUES ($1, 'Existing', 'User', $2, $3, 'existing@example.com', true, $3, 'user')"#,
    )
    .bind(existing_user_id)
    .bind(Utc::now().to_rfc3339())
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert existing user");

    sqlx::query(
        r#"INSERT INTO "webServerSettings" ("id", "instanceOwnerId", "created_at", "updated_at")
           VALUES ('settings-1', NULL, $1, $1)"#,
    )
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert settings with null instanceOwnerId");

    // Existing user row with no 'owner' member must block onboarding.
    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        Some(json!({
            "email": "attacker@example.com",
            "password": TEST_PASSWORD,
            "name": "Attacker"
        })),
    )
    .await;
    assert_eq!(res.status, 403, "expected 403 when user already exists: {}", res.body);
    let user_count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "user""#)
        .fetch_one(&pool)
        .await
        .expect("count users");
    assert_eq!(user_count, 1);
    let owner_id: Option<String> =
        sqlx::query_scalar(r#"SELECT "instanceOwnerId" FROM "webServerSettings" WHERE "id" = 'settings-1'"#)
            .fetch_one(&pool)
            .await
            .expect("fetch instanceOwnerId");
    assert_eq!(owner_id, None);

    // Non-NULL instanceOwnerId must also block onboarding and stay untouched.
    sqlx::query(
        r#"UPDATE "webServerSettings" SET "instanceOwnerId" = $1 WHERE "id" = 'settings-1'"#,
    )
    .bind(existing_user_id)
    .execute(&pool)
    .await
    .expect("set instanceOwnerId");

    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        Some(json!({
            "email": "attacker2@example.com",
            "password": TEST_PASSWORD,
            "name": "Attacker2"
        })),
    )
    .await;
    assert_eq!(
        res.status, 403,
        "expected 403 when instanceOwnerId is already set: {}",
        res.body
    );
    let user_count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "user""#)
        .fetch_one(&pool)
        .await
        .expect("count users");
    assert_eq!(user_count, 1);
    let owner_id: Option<String> =
        sqlx::query_scalar(r#"SELECT "instanceOwnerId" FROM "webServerSettings" WHERE "id" = 'settings-1'"#)
            .fetch_one(&pool)
            .await
            .expect("fetch instanceOwnerId");
    assert_eq!(owner_id.as_deref(), Some(existing_user_id));
}

#[tokio::test]
async fn test_client_ip_respects_trust_proxy_flag() {
    let Some((pool, _guard)) = setup_migrated_pool("trust_proxy").await else {
        eprintln!("skipping postgres test: TEST_DATABASE_URL not set");
        return;
    };

    let untrusted_state = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("state"));
    assert!(!untrusted_state.trust_proxy);
    let untrusted_app = Router::new().nest("/api/auth", auth_router(untrusted_state));

    let trusted_state = Arc::new(
        AuthState::new(pool.clone(), TEST_SECRET, false)
            .expect("state")
            .with_trust_proxy(true),
    );
    assert!(trusted_state.trust_proxy);
    let trusted_app = Router::new().nest("/api/auth", auth_router(trusted_state));

    // Sign up with spoofed forwarding headers while trust_proxy = false.
    let res = send_request_with_options(
        &untrusted_app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        &[
            ("X-Forwarded-For", "203.0.113.99, 10.0.0.1"),
            ("X-Real-IP", "198.51.100.7"),
        ],
        Some(json!({
            "email": "proxy-owner@example.com",
            "password": TEST_PASSWORD,
            "name": "Proxy"
        })),
        true,
    )
    .await;
    assert_eq!(res.status, 200, "sign-up body: {}", res.body);
    let signup_tok = res.json()["token"].as_str().expect("token").to_string();
    let signup_ip: Option<String> =
        sqlx::query_scalar(r#"SELECT "ip_address" FROM "session" WHERE "token" = $1"#)
            .bind(&signup_tok)
            .fetch_one(&pool)
            .await
            .expect("fetch signup ip");
    assert_eq!(signup_ip.as_deref(), Some("127.0.0.1"));

    // Sign in with spoofed forwarding headers while trust_proxy = false -> ignored.
    let res = send_request_with_options(
        &untrusted_app,
        "POST",
        "/api/auth/sign-in/email",
        None,
        &[
            ("X-Forwarded-For", "203.0.113.99"),
            ("X-Real-IP", "198.51.100.7"),
        ],
        Some(json!({
            "email": "proxy-owner@example.com",
            "password": TEST_PASSWORD
        })),
        true,
    )
    .await;
    assert_eq!(res.status, 200, "sign-in body: {}", res.body);
    let untrusted_tok = res.json()["token"].as_str().expect("token").to_string();
    let untrusted_ip: Option<String> =
        sqlx::query_scalar(r#"SELECT "ip_address" FROM "session" WHERE "token" = $1"#)
            .bind(&untrusted_tok)
            .fetch_one(&pool)
            .await
            .expect("fetch untrusted ip");
    assert_eq!(untrusted_ip.as_deref(), Some("127.0.0.1"));

    // Sign in with trust_proxy = true honors first valid X-Forwarded-For IP.
    let res = send_request_with_options(
        &trusted_app,
        "POST",
        "/api/auth/sign-in/email",
        None,
        &[
            ("X-Forwarded-For", "not-an-ip, 203.0.113.42, 10.0.0.1"),
            ("X-Real-IP", "198.51.100.7"),
        ],
        Some(json!({
            "email": "proxy-owner@example.com",
            "password": TEST_PASSWORD
        })),
        true,
    )
    .await;
    assert_eq!(res.status, 200, "trusted sign-in body: {}", res.body);
    let trusted_tok = res.json()["token"].as_str().expect("token").to_string();
    let trusted_ip: Option<String> =
        sqlx::query_scalar(r#"SELECT "ip_address" FROM "session" WHERE "token" = $1"#)
            .bind(&trusted_tok)
            .fetch_one(&pool)
            .await
            .expect("fetch trusted ip");
    assert_eq!(trusted_ip.as_deref(), Some("203.0.113.42"));

    // Sign in with trust_proxy = true falls back to valid X-Real-IP when X-Forwarded-For is invalid.
    let res = send_request_with_options(
        &trusted_app,
        "POST",
        "/api/auth/sign-in/email",
        None,
        &[
            ("X-Forwarded-For", "not-an-ip"),
            ("X-Real-IP", "198.51.100.7"),
        ],
        Some(json!({
            "email": "proxy-owner@example.com",
            "password": TEST_PASSWORD
        })),
        true,
    )
    .await;
    assert_eq!(res.status, 200, "real-ip sign-in body: {}", res.body);
    let real_ip_tok = res.json()["token"].as_str().expect("token").to_string();
    let real_ip: Option<String> =
        sqlx::query_scalar(r#"SELECT "ip_address" FROM "session" WHERE "token" = $1"#)
            .bind(&real_ip_tok)
            .fetch_one(&pool)
            .await
            .expect("fetch real ip");
    assert_eq!(real_ip.as_deref(), Some("198.51.100.7"));
}

#[tokio::test]
async fn test_set_active_org_null_persists_in_get_session() {
    let Some((pool, _guard)) = setup_migrated_pool("set_active_null").await else {
        eprintln!("skipping postgres test: TEST_DATABASE_URL not set");
        return;
    };

    let state = Arc::new(AuthState::new(pool, TEST_SECRET, false).expect("state"));
    let app = Router::new().nest("/api/auth", auth_router(state));

    let res = send_request(
        &app,
        "POST",
        "/api/auth/sign-up/email",
        None,
        Some(json!({
            "email": "null-org@example.com",
            "password": TEST_PASSWORD,
            "name": "NullOrg"
        })),
    )
    .await;
    assert_eq!(res.status, 200, "sign-up body: {}", res.body);
    let set_cookie = res
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("Set-Cookie header");
    let cookie = cookie_pair_from_set_cookie(set_cookie);

    let initial = send_request(&app, "GET", "/api/auth/get-session", Some(&cookie), None).await;
    assert_eq!(initial.status, 200);
    assert!(
        initial.json()["session"]["activeOrganizationId"].is_string(),
        "default org should be populated on sign-up"
    );

    let cleared = send_request(
        &app,
        "POST",
        "/api/auth/organization/set-active",
        Some(&cookie),
        Some(json!({ "organizationId": null })),
    )
    .await;
    assert_eq!(cleared.status, 200);
    assert_eq!(cleared.json(), Value::Null);

    let after = send_request(&app, "GET", "/api/auth/get-session", Some(&cookie), None).await;
    assert_eq!(after.status, 200);
    assert_eq!(after.json()["session"]["activeOrganizationId"], Value::Null);
}

#[test]
fn test_normalize_email_rejects_malformed_addresses() {
    for bad in [
        "a@b@c.com",
        "a@.com",
        "a@b.",
        "a@b..c.com",
        ".a@b.com",
        "a.@b.com",
        "a..b@c.com",
        "a b@c.com",
        "a@b c.com",
        "@b.com",
        "a@",
        "a@localhost",
        "",
        "   ",
    ] {
        assert_eq!(
            dogploy_auth::routes::normalize_email(bad),
            None,
            "expected email {bad:?} to be rejected"
        );
    }

    assert_eq!(
        dogploy_auth::routes::normalize_email("  Owner+Tag@Sub.Example.COM  "),
        Some("owner+tag@sub.example.com".to_owned())
    );
}

#[test]
fn test_hash_password_rejects_over_72_bytes() {
    assert_eq!(dogploy_auth::password::MAX_PASSWORD_BYTES, 72);
    assert!(hash_password(&"a".repeat(73)).is_err());
    assert!(hash_password(&format!("Aa1!{}", "é".repeat(35))).is_err());
    let max_ok = format!("Aa1!{}", "a".repeat(68));
    assert_eq!(max_ok.len(), 72);
    let hash = hash_password(&max_ok).expect("72-byte password should hash");
    assert!(verify_password(&max_ok, &hash));
}
