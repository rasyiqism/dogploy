use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{Duration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::api::{build_trpc_router, AppServices};
use dogploy_server::{build_app, AppState};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "api-phase4-test-secret-do-not-use-0123456789abcdef0123456789ab";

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
    let db_name = format!("dogploy_api_p4_{}_{}", std::process::id(), nanos);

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

    let migrations_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations-upstream");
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
    .expect("connect to admin DB");
    let _ = sqlx::query(&format!(
        r#"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid()"#
    ))
    .execute(&admin_pool)
    .await;
    let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}

struct TestServer {
    addr: std::net::SocketAddr,
    _services: Arc<AppServices>,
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
    .expect("resolve secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));
    let paths = BasePaths::new(std::env::temp_dir().join("dogploy-test-phase4"));
    let queue = DeploymentQueue::new(
        Arc::new(|_| 2),
        Arc::new(|_| Box::pin(async move { Ok(()) })),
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
        _services: services,
        handle,
    }
}

struct TrpcResp {
    status: u16,
    raw_body: String,
    json: Value,
}

async fn raw_http_with_headers(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
    let mut has_host = false;
    let mut header_lines = String::new();
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        header_lines.push_str(&format!("{k}: {v}\r\n"));
    }
    let host_line = if has_host { "" } else { "Host: localhost\r\n" };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n{host_line}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{header_lines}",
        body_bytes.len()
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    stream.write_all(body_bytes).await.expect("write body");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let resp_str = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_out) = resp_str.split_once("\r\n\r\n").expect("http split");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status");
    (status, body_out.to_owned())
}

async fn trpc_query(
    addr: std::net::SocketAddr,
    proc_name: &str,
    cookie: Option<&str>,
    extra_headers: &[(&str, &str)],
    input: Option<Value>,
) -> TrpcResp {
    let path = match input {
        Some(v) => {
            let encoded = urlencoding::encode(&json!({ "json": v }).to_string()).into_owned();
            format!("/api/trpc/{proc_name}?input={encoded}")
        }
        None => format!("/api/trpc/{proc_name}"),
    };
    let (status, raw_body) =
        raw_http_with_headers(addr, "GET", &path, cookie, extra_headers, None).await;
    let json: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    TrpcResp {
        status,
        raw_body,
        json,
    }
}

async fn trpc_mutate(
    addr: std::net::SocketAddr,
    proc_name: &str,
    cookie: Option<&str>,
    input: Value,
) -> TrpcResp {
    let body = json!({ "json": input }).to_string();
    let (status, raw_body) = raw_http_with_headers(
        addr,
        "POST",
        &format!("/api/trpc/{proc_name}"),
        cookie,
        &[],
        Some(&body),
    )
    .await;
    let json: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    TrpcResp {
        status,
        raw_body,
        json,
    }
}

fn data_of(resp: &TrpcResp) -> &Value {
    &resp.json["result"]["data"]["json"]
}

fn err_code_of(resp: &TrpcResp) -> Option<&str> {
    resp.json["error"]["json"]["data"]["code"].as_str()
}

fn err_message_of(resp: &TrpcResp) -> Option<&str> {
    resp.json["error"]["json"]["message"].as_str()
}

#[allow(clippy::too_many_arguments)]
async fn seed_user_and_session(
    pool: &PgPool,
    user_id: &str,
    email: &str,
    org_id: &str,
    role: &str,
    session_id: &str,
    token: &str,
    verified_sensitive: bool,
) -> String {
    let pw_hash = hash_password("TestPass123!").expect("hash");
    sqlx::query(
        r#"
        INSERT INTO "user" ("id", "firstName", "lastName", "email", "email_verified", "role", "licenseKey", "enablePaidFeatures", "createdAt", "updated_at")
        VALUES ($1, 'Test', 'User', $2, true, $3, 'SECRET-LICENSE-KEY-SHOULD-NOT-LEAK', true, NOW()::text, NOW())
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(email)
    .bind(role)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"
        INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
        VALUES ($1, $2, 'credential', $3, $4, NOW(), NOW())
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(format!("acc-{user_id}"))
    .bind(user_id)
    .bind(user_id)
    .bind(pw_hash)
    .execute(pool)
    .await
    .expect("insert account");

    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "owner_id", "created_at", "require_sensitive_action_verification")
        VALUES ($1, $2, $3, $4, NOW(), true)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(org_id)
    .bind(format!("Org {org_id}"))
    .bind(format!("org-{org_id}"))
    .bind(user_id)
    .execute(pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at")
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(format!("mem-{user_id}-{org_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await
    .expect("insert member");

    let expires_at = (Utc::now() + Duration::hours(24)).naive_utc();
    let created_at = if verified_sensitive {
        Utc::now().naive_utc()
    } else {
        (Utc::now() - Duration::minutes(10)).naive_utc()
    };
    let sensitive_verified_at = if verified_sensitive {
        Some(Utc::now().naive_utc())
    } else {
        None
    };
    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "token", "expires_at", "user_id", "active_organization_id", "created_at", "updated_at", "sensitive_verified_at")
        VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7)
        "#,
    )
    .bind(session_id)
    .bind(token)
    .bind(expires_at)
    .bind(user_id)
    .bind(org_id)
    .bind(created_at)
    .bind(sensitive_verified_at)
    .execute(pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(token, TEST_SECRET);
    format!("{SESSION_COOKIE_NAME}={signed}")
}

#[tokio::test]
async fn phase4_admin_user_settings_and_enterprise_exclusions() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("SKIP: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let srv = spawn_server(pool.clone()).await;

    // Reset webServerSettings so our seeded row is the sole row
    sqlx::query(r#"DELETE FROM "webServerSettings""#)
        .execute(&pool)
        .await
        .expect("clear webServerSettings");
    sqlx::query(
        r#"
        INSERT INTO "webServerSettings" ("id", "serverIp", "certificateType", "https", "agentConfig", "created_at", "updated_at")
        VALUES (
            'wss-1',
            '127.0.0.1',
            'none',
            false,
            '{"token":"INITIAL-AGENT-SECRET-TOKEN-999","interval":60,"retentionDays":30,"thresholds":{"cpu":80,"memory":85}}'::jsonb,
            NOW(),
            NOW()
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert webServerSettings");

    // Seed org-1 owner (verified & unverified) and member, plus org-2 owner
    let owner_verified = seed_user_and_session(
        &pool,
        "u-owner-1",
        "owner1@example.com",
        "org-1",
        "owner",
        "sess-owner-1v",
        "tok-owner-1v",
        true,
    )
    .await;
    let owner_unverified = seed_user_and_session(
        &pool,
        "u-owner-1",
        "owner1@example.com",
        "org-1",
        "owner",
        "sess-owner-1u",
        "tok-owner-1u",
        false,
    )
    .await;
    let member_cookie = seed_user_and_session(
        &pool,
        "u-member-1",
        "member1@example.com",
        "org-1",
        "member",
        "sess-member-1",
        "tok-member-1",
        true,
    )
    .await;
    let other_owner = seed_user_and_session(
        &pool,
        "u-owner-2",
        "owner2@example.com",
        "org-2",
        "owner",
        "sess-owner-2",
        "tok-owner-2",
        true,
    )
    .await;

    // ------------------------------------------------------------------
    // 1. admin.getAgentSettings & admin.setupMonitoring
    // ------------------------------------------------------------------
    let r = trpc_query(srv.addr, "admin.getAgentSettings", Some(&member_cookie), &[], None).await;
    assert_eq!(r.status, 403, "member must be forbidden: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("FORBIDDEN"));

    let r = trpc_mutate(srv.addr, "admin.setupMonitoring", Some(&member_cookie), json!({})).await;
    assert_eq!(r.status, 403, "member must be forbidden: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("FORBIDDEN"));

    let r = trpc_mutate(srv.addr, "admin.setupMonitoring", Some(&owner_unverified), json!({})).await;
    assert_eq!(r.status, 403, "unverified owner must be forbidden: {}", r.raw_body);
    assert_eq!(err_message_of(&r), Some("SENSITIVE_VERIFICATION_REQUIRED"));

    let r = trpc_query(srv.addr, "admin.getAgentSettings", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "getAgentSettings failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["hasToken"], json!(true));
    assert_eq!(data_of(&r)["interval"], json!(60));
    assert_eq!(data_of(&r)["retentionDays"], json!(30));
    assert!(
        !r.raw_body.contains("INITIAL-AGENT-SECRET-TOKEN-999"),
        "agent token MUST NOT leak: {}",
        r.raw_body
    );

    // Invalid interval rejected
    let r = trpc_mutate(
        srv.addr,
        "admin.setupMonitoring",
        Some(&owner_verified),
        json!({ "agentConfig": { "interval": 5 } }),
    )
    .await;
    assert_eq!(r.status, 400, "interval < 10 must fail: {}", r.raw_body);

    // Valid update persists config, redacts token, and is honest about deployment
    let r = trpc_mutate(
        srv.addr,
        "admin.setupMonitoring",
        Some(&owner_verified),
        json!({
            "agentConfig": {
                "token": "NEW-SUPER-SECRET-TOKEN-XYZ",
                "interval": 30,
                "retentionDays": 14,
                "thresholds": { "cpu": 75, "memory": 90 }
            }
        }),
    )
    .await;
    assert_eq!(r.status, 200, "setupMonitoring failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["updated"], json!(true));
    assert_eq!(data_of(&r)["hasToken"], json!(true));
    assert_eq!(data_of(&r)["interval"], json!(30));
    assert_eq!(data_of(&r)["retentionDays"], json!(14));
    assert_eq!(data_of(&r)["agentDeployed"], json!(false));
    assert!(
        !r.raw_body.contains("NEW-SUPER-SECRET-TOKEN-XYZ"),
        "new agent token MUST NOT leak: {}",
        r.raw_body
    );

    // Verify stored token in DB is encrypted with enc:v1: and not plaintext
    let stored_token: String = sqlx::query_scalar(
        r#"SELECT "agentConfig"->>'token' FROM "webServerSettings" WHERE "id" = 'wss-1'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("read stored agentConfig token");
    assert!(
        stored_token.starts_with("enc:v1:"),
        "stored agentConfig.token must be encrypted with enc:v1:, got: {stored_token}"
    );
    assert!(
        !stored_token.contains("NEW-SUPER-SECRET-TOKEN-XYZ"),
        "stored agentConfig.token must not contain plaintext secret"
    );

    // ------------------------------------------------------------------
    // 2. user.listPasskeys (strictly scoped, no public_key/credential_id)
    // ------------------------------------------------------------------
    sqlx::query(
        r#"
        INSERT INTO "passkey" ("id", "name", "public_key", "user_id", "credential_id", "counter", "device_type", "backed_up", "created_at", "aaguid")
        VALUES
            ('pk-1', 'Owner Key', 'SECRET-PUBKEY-1', 'u-owner-1', 'SECRET-CREDID-1', 1, 'multiDevice', true, NOW(), 'aaguid-1'),
            ('pk-2', 'Other Key', 'SECRET-PUBKEY-2', 'u-owner-2', 'SECRET-CREDID-2', 2, 'singleDevice', false, NOW(), 'aaguid-2')
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert passkeys");

    let r = trpc_query(srv.addr, "user.listPasskeys", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "listPasskeys failed: {}", r.raw_body);
    let list = data_of(&r).as_array().expect("passkey array");
    assert_eq!(list.len(), 1, "must only return caller's passkeys");
    assert_eq!(list[0]["id"], json!("pk-1"));
    assert_eq!(list[0]["name"], json!("Owner Key"));
    assert!(!r.raw_body.contains("SECRET-PUBKEY-1"));
    assert!(!r.raw_body.contains("SECRET-CREDID-1"));
    assert!(!r.raw_body.contains("pk-2"));

    // ------------------------------------------------------------------
    // 3. user.getBackups (admin RBAC, strictly scoped to user+org, no secrets)
    // ------------------------------------------------------------------
    sqlx::query(
        r#"
        INSERT INTO "destination" ("destinationId", "name", "provider", "accessKey", "secretAccessKey", "bucket", "region", "endpoint", "encryptionEnabled", "encryptionKey", "organizationId", "createdAt")
        VALUES
            ('dst-1', 'Org1 Dest', 'S3', 'AKIA-SECRET-1', 'SECRET-KEY-1', 'bkt-1', 'us-east-1', 'https://s3.example.com', true, 'ENC-KEY-1', 'org-1', '2026-01-01T00:00:00Z'),
            ('dst-2', 'Org2 Dest', 'S3', 'AKIA-SECRET-2', 'SECRET-KEY-2', 'bkt-2', 'us-east-1', 'https://s3.example.com', true, 'ENC-KEY-2', 'org-2', '2026-01-01T00:00:00Z')
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert destinations");

    sqlx::query(
        r#"
        INSERT INTO "backup" ("backupId", "appName", "schedule", "enabled", "database", "prefix", "destinationId", "backupType", "databaseType", "userId")
        VALUES
            ('bkp-1', 'app-1', '0 0 * * *', true, 'db1', 'pref', 'dst-1', 'database', 'postgres', 'u-owner-1'),
            ('bkp-2', 'app-2', '0 0 * * *', true, 'db2', 'pref', 'dst-2', 'database', 'postgres', 'u-owner-2'),
            ('bkp-3', 'app-3', '0 0 * * *', true, 'db3', 'pref', 'dst-1', 'database', 'postgres', 'u-owner-2')
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert backups");

    let r = trpc_query(srv.addr, "user.getBackups", Some(&member_cookie), &[], None).await;
    assert_eq!(r.status, 403, "member must be forbidden on getBackups: {}", r.raw_body);

    let r = trpc_query(srv.addr, "user.getBackups", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "getBackups failed: {}", r.raw_body);
    let backups = data_of(&r)["backups"].as_array().expect("backups array");
    assert_eq!(backups.len(), 1, "must only include caller's org-scoped backup");
    assert_eq!(backups[0]["backupId"], json!("bkp-1"));
    assert!(!r.raw_body.contains("AKIA-SECRET-1"));
    assert!(!r.raw_body.contains("SECRET-KEY-1"));
    assert!(!r.raw_body.contains("ENC-KEY-1"));
    assert!(!r.raw_body.contains("SECRET-LICENSE-KEY-SHOULD-NOT-LEAK"));
    assert!(!r.raw_body.contains("bkp-2"));
    assert!(!r.raw_body.contains("bkp-3"));

    // ------------------------------------------------------------------
    // 4. user.getMonitoringStatus & user.getServerMetrics
    // ------------------------------------------------------------------
    let r = trpc_query(srv.addr, "user.getMonitoringStatus", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "getMonitoringStatus failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["enabled"], json!(true));
    assert_eq!(data_of(&r)["enabledFeatures"], json!(true));
    assert!(!r.raw_body.contains("NEW-SUPER-SECRET-TOKEN-XYZ"));

    let r = trpc_query(srv.addr, "user.getServerMetrics", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "getServerMetrics failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["id"], json!("u-owner-1"));
    assert!(!r.raw_body.contains("SECRET-LICENSE-KEY-SHOULD-NOT-LEAK"));
    assert!(!r.raw_body.contains("NEW-SUPER-SECRET-TOKEN-XYZ"));

    // Other owner sees their own profile only
    let r = trpc_query(srv.addr, "user.getServerMetrics", Some(&other_owner), &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(data_of(&r)["id"], json!("u-owner-2"));

    // ------------------------------------------------------------------
    // 5. settings.getOpenApiDocument
    // ------------------------------------------------------------------
    let r = trpc_query(srv.addr, "settings.getOpenApiDocument", None, &[], None).await;
    assert_eq!(r.status, 401, "unauthenticated must be 401: {}", r.raw_body);

    // trust_proxy is false in spawn_server: x-forwarded-proto: https MUST be ignored
    let r = trpc_query(
        srv.addr,
        "settings.getOpenApiDocument",
        Some(&member_cookie),
        &[("x-forwarded-proto", "https"), ("host", "panel.example.com")],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "getOpenApiDocument failed: {}", r.raw_body);
    let doc = data_of(&r);
    assert_eq!(doc["openapi"], json!("3.1.0"));
    assert_eq!(doc["info"]["title"], json!("Dokploy API"));
    assert_eq!(doc["servers"][0]["url"], json!("http://panel.example.com/api"));
    assert!(doc["paths"].is_object());
    assert!(doc["components"]["securitySchemes"]["apiKey"].is_object());

    // Unsafe Host header MUST fall back to localhost:3000
    let r = trpc_query(
        srv.addr,
        "settings.getOpenApiDocument",
        Some(&member_cookie),
        &[("x-forwarded-proto", "https"), ("host", "evil.com/path@foo")],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "getOpenApiDocument unsafe host failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["servers"][0]["url"], json!("http://localhost:3000/api"));

    // ------------------------------------------------------------------
    // 6. settings.pullUpdateImage (RBAC, sensitive verification, tag validation, honest 501)
    // ------------------------------------------------------------------
    let r = trpc_mutate(srv.addr, "settings.pullUpdateImage", Some(&member_cookie), json!({})).await;
    assert_eq!(r.status, 403, "member must be forbidden: {}", r.raw_body);

    let r = trpc_mutate(srv.addr, "settings.pullUpdateImage", Some(&owner_unverified), json!({})).await;
    assert_eq!(r.status, 403, "unverified owner must be forbidden: {}", r.raw_body);
    assert_eq!(err_message_of(&r), Some("SENSITIVE_VERIFICATION_REQUIRED"));

    let r = trpc_mutate(
        srv.addr,
        "settings.pullUpdateImage",
        Some(&owner_verified),
        json!({ "tag": "v0.32.0; id" }),
    )
    .await;
    assert_eq!(r.status, 400, "invalid tag must be rejected: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "settings.pullUpdateImage",
        Some(&owner_verified),
        json!({ "tag": "v0.32.0" }),
    )
    .await;
    assert_eq!(r.status, 501, "pullUpdateImage must return honest 501: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("NOT_IMPLEMENTED"));

    // ------------------------------------------------------------------
    // 7. Enterprise procedures MUST remain 501 NOT_IMPLEMENTED
    // ------------------------------------------------------------------
    for proc_name in ["settings.updateEnforceSSO", "settings.updateRemoteServersOnly"] {
        let r = trpc_mutate(srv.addr, proc_name, Some(&owner_verified), json!({})).await;
        assert_eq!(
            r.status, 501,
            "{proc_name} must remain 501 NOT_IMPLEMENTED: {}",
            r.raw_body
        );
        assert_eq!(err_code_of(&r), Some("NOT_IMPLEMENTED"));
    }

    // ------------------------------------------------------------------
    // 8. Server agent, monitoring, permissions, and setupWithLogs (29/29)
    // ------------------------------------------------------------------
    sqlx::query(
        r#"
        INSERT INTO "server" (
            "serverId", "name", "ipAddress", "port", "username",
            "appName", "enableDockerCleanup", "createdAt", "organizationId",
            "serverStatus", "serverType", "command", "agentConfig"
        )
        VALUES
            (
                'srv-1', 'Org1 Server', '10.0.0.10', 22, 'root',
                'srv-app-1', true, '2026-01-01T00:00:00Z', 'org-1',
                'active'::"serverStatus", 'deploy'::"serverType", 'SECRET-CMD-1',
                '{"token":"","interval":60,"retentionDays":30,"thresholds":{"cpu":0,"memory":0}}'::jsonb
            ),
            (
                'srv-2', 'Org2 Server', '10.0.0.20', 22, 'root',
                'srv-app-2', true, '2026-01-02T00:00:00Z', 'org-2',
                'active'::"serverStatus", 'build'::"serverType", 'SECRET-CMD-2',
                '{"token":"OTHER-ORG-AGENT-TOKEN-999","interval":60,"retentionDays":30,"thresholds":{"cpu":80,"memory":80}}'::jsonb
            )
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert servers");

    // 8a. server.allForPermissions (org-scoped, member FORBIDDEN, no secret fields)
    let r = trpc_query(srv.addr, "server.allForPermissions", Some(&member_cookie), &[], None).await;
    assert_eq!(r.status, 403, "member must be forbidden on allForPermissions: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("FORBIDDEN"));

    let r = trpc_query(srv.addr, "server.allForPermissions", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "allForPermissions failed: {}", r.raw_body);
    let srvs = data_of(&r).as_array().expect("servers array");
    assert_eq!(srvs.len(), 1, "must only return org-1 servers");
    assert_eq!(srvs[0]["serverId"], json!("srv-1"));
    assert_eq!(srvs[0]["name"], json!("Org1 Server"));
    assert_eq!(srvs[0]["ipAddress"], json!("10.0.0.10"));
    assert_eq!(srvs[0]["serverType"], json!("deploy"));
    assert!(!r.raw_body.contains("SECRET-CMD-1"));
    assert!(!r.raw_body.contains("agentConfig"));
    assert!(!r.raw_body.contains("OTHER-ORG-AGENT-TOKEN-999"));
    assert!(!r.raw_body.contains("srv-2"));

    // 8b. server.getAgentSettings before configuration (hasToken: false, cross-org NOT_FOUND)
    let r = trpc_query(
        srv.addr,
        "server.getAgentSettings",
        Some(&member_cookie),
        &[],
        Some(json!({ "serverId": "srv-1" })),
    )
    .await;
    assert_eq!(r.status, 403, "member must be forbidden on getAgentSettings: {}", r.raw_body);

    let r = trpc_query(
        srv.addr,
        "server.getAgentSettings",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-2" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org getAgentSettings must be 404: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("NOT_FOUND"));
    assert!(!r.raw_body.contains("OTHER-ORG-AGENT-TOKEN-999"));

    let r = trpc_query(
        srv.addr,
        "server.getAgentSettings",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1" })),
    )
    .await;
    assert_eq!(r.status, 200, "getAgentSettings failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["hasToken"], json!(false));

    // 8c. server.getAgentMetrics / LatestContainers / ContainerMetrics / SendError (unconfigured & cross-org)
    let r = trpc_query(
        srv.addr,
        "server.getAgentMetrics",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-2", "range": "1h" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org getAgentMetrics must be 404: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("NOT_FOUND"));

    let r = trpc_query(
        srv.addr,
        "server.getAgentMetrics",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1", "range": "1h" })),
    )
    .await;
    assert_eq!(r.status, 200, "unconfigured getAgentMetrics failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["enabled"], json!(false));
    assert_eq!(data_of(&r)["ip"], json!("10.0.0.10"));
    assert_eq!(data_of(&r)["info"], Value::Null);
    assert_eq!(data_of(&r)["points"], json!([]));

    let r = trpc_query(
        srv.addr,
        "server.getAgentLatestContainers",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-2" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org getAgentLatestContainers must be 404: {}", r.raw_body);

    let r = trpc_query(
        srv.addr,
        "server.getAgentLatestContainers",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1" })),
    )
    .await;
    assert_eq!(r.status, 200, "unconfigured getAgentLatestContainers failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["timestamp"], Value::Null);
    assert_eq!(data_of(&r)["containers"], json!([]));

    let r = trpc_query(
        srv.addr,
        "server.getAgentSendError",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-2" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org getAgentSendError must be 404: {}", r.raw_body);

    let r = trpc_query(
        srv.addr,
        "server.getAgentSendError",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1" })),
    )
    .await;
    assert_eq!(r.status, 200, "unconfigured getAgentSendError failed: {}", r.raw_body);
    assert_eq!(data_of(&r), &Value::Null);

    let r = trpc_query(
        srv.addr,
        "server.getAgentContainerMetrics",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-2", "appName": "web", "range": "1h" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org getAgentContainerMetrics must be 404: {}", r.raw_body);

    let r = trpc_query(
        srv.addr,
        "server.getAgentContainerMetrics",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1", "appName": "web", "range": "1h" })),
    )
    .await;
    assert_eq!(r.status, 200, "unconfigured getAgentContainerMetrics failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["enabled"], json!(false));
    assert_eq!(data_of(&r)["points"], json!([]));

    // 8d. server.setupMonitoring (RBAC, sensitive verification, cross-org NOT_FOUND, enc:v1: encryption)
    let r = trpc_mutate(
        srv.addr,
        "server.setupMonitoring",
        Some(&member_cookie),
        json!({ "serverId": "srv-1" }),
    )
    .await;
    assert_eq!(r.status, 403, "member must be forbidden on setupMonitoring: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "server.setupMonitoring",
        Some(&owner_unverified),
        json!({ "serverId": "srv-1" }),
    )
    .await;
    assert_eq!(r.status, 403, "unverified owner must be forbidden on setupMonitoring: {}", r.raw_body);
    assert_eq!(err_message_of(&r), Some("SENSITIVE_VERIFICATION_REQUIRED"));

    let r = trpc_mutate(
        srv.addr,
        "server.setupMonitoring",
        Some(&owner_verified),
        json!({ "serverId": "srv-2", "agentConfig": { "token": "TRY-OVERWRITE" } }),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org setupMonitoring must be 404: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "server.setupMonitoring",
        Some(&owner_verified),
        json!({
            "serverId": "srv-1",
            "agentConfig": {
                "token": "SERVER-AGENT-SECRET-TOKEN-12345",
                "interval": 30,
                "retentionDays": 14,
                "thresholds": { "cpu": 80, "memory": 90 }
            }
        }),
    )
    .await;
    assert_eq!(r.status, 200, "server.setupMonitoring failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["updated"], json!(true));
    assert_eq!(data_of(&r)["hasToken"], json!(true));
    assert_eq!(data_of(&r)["interval"], json!(30));
    assert_eq!(data_of(&r)["retentionDays"], json!(14));
    assert_eq!(data_of(&r)["agentDeployed"], json!(false));
    assert!(!r.raw_body.contains("SERVER-AGENT-SECRET-TOKEN-12345"));
    assert!(!r.raw_body.contains("enc:v1:"));

    let stored_srv_token: String = sqlx::query_scalar(
        r#"SELECT "agentConfig"->>'token' FROM "server" WHERE "serverId" = 'srv-1'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("read server agentConfig token");
    assert!(
        stored_srv_token.starts_with("enc:v1:"),
        "server agentConfig.token must be encrypted with enc:v1:, got: {stored_srv_token}"
    );
    assert!(!stored_srv_token.contains("SERVER-AGENT-SECRET-TOKEN-12345"));

    // Confirm getAgentSettings is still redacted after encryption
    let r = trpc_query(
        srv.addr,
        "server.getAgentSettings",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1" })),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(data_of(&r)["hasToken"], json!(true));
    assert!(!r.raw_body.contains("SERVER-AGENT-SECRET-TOKEN-12345"));
    assert!(!r.raw_body.contains("enc:v1:"));

    // 8e. Seed real agent_metric row and verify metrics endpoints return real DB data
    sqlx::query(
        r#"
        INSERT INTO "agent_metric" ("serverId", "type", "info", "host", "containers", "createdAt")
        VALUES (
            'srv-1',
            '1m'::"agentMetricType",
            '{"hostname":"node-1","os":"linux","kernel":"6.8","arch":"amd64","cpuModel":"EPYC","cpuCores":4}'::jsonb,
            '{"cpu":23.5,"load":[0.4,0.3,0.2],"memUsed":1024,"memTotal":4096,"swapUsed":0,"swapTotal":0,"diskUsed":100,"diskTotal":500,"diskRead":10,"diskWrite":20,"netRx":50,"netTx":60,"uptime":3600}'::jsonb,
            '[{"id":"c1","name":"low-cpu","cpu":2.0,"memUsed":128,"memLimit":512,"netRx":1,"netTx":2,"diskRead":0,"diskWrite":0},{"id":"c2","name":"web-app","service":"web-app","cpu":18.5,"memUsed":512,"memLimit":1024,"netRx":10,"netTx":20,"diskRead":5,"diskWrite":6}]'::jsonb,
            NOW()
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert agent_metric");

    let r = trpc_query(
        srv.addr,
        "server.getAgentMetrics",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1", "range": "1h" })),
    )
    .await;
    assert_eq!(r.status, 200, "seeded getAgentMetrics failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["enabled"], json!(true));
    assert_eq!(data_of(&r)["info"]["hostname"], json!("node-1"));
    assert_eq!(data_of(&r)["points"].as_array().unwrap().len(), 1);
    assert_eq!(data_of(&r)["points"][0]["cpu"], json!(23.5));

    let r = trpc_query(
        srv.addr,
        "server.getAgentLatestContainers",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1" })),
    )
    .await;
    assert_eq!(r.status, 200, "seeded getAgentLatestContainers failed: {}", r.raw_body);
    let containers = data_of(&r)["containers"].as_array().unwrap();
    assert_eq!(containers.len(), 2);
    assert_eq!(containers[0]["name"], json!("web-app"), "must sort by cpu descending");
    assert_eq!(containers[1]["name"], json!("low-cpu"));

    let r = trpc_query(
        srv.addr,
        "server.getAgentContainerMetrics",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-1", "appName": "web-app", "range": "1h" })),
    )
    .await;
    assert_eq!(r.status, 200, "seeded getAgentContainerMetrics failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["enabled"], json!(true));
    assert_eq!(data_of(&r)["points"].as_array().unwrap().len(), 1);
    assert_eq!(data_of(&r)["points"][0]["cpu"], json!(18.5));
    assert_eq!(data_of(&r)["points"][0]["replicas"], json!(1));

    // 8f. server.setupWithLogs (RBAC, sensitive verification, cross-org NOT_FOUND, honest 501)
    let r = trpc_mutate(
        srv.addr,
        "server.setupWithLogs",
        Some(&member_cookie),
        json!({ "serverId": "srv-1" }),
    )
    .await;
    assert_eq!(r.status, 403, "member must be forbidden on setupWithLogs: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "server.setupWithLogs",
        Some(&owner_unverified),
        json!({ "serverId": "srv-1" }),
    )
    .await;
    assert_eq!(r.status, 403, "unverified owner must be forbidden on setupWithLogs: {}", r.raw_body);
    assert_eq!(err_message_of(&r), Some("SENSITIVE_VERIFICATION_REQUIRED"));

    let r = trpc_mutate(
        srv.addr,
        "server.setupWithLogs",
        Some(&owner_verified),
        json!({ "serverId": "srv-2" }),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org setupWithLogs must be 404: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "server.setupWithLogs",
        Some(&owner_verified),
        json!({ "serverId": "srv-1" }),
    )
    .await;
    assert_eq!(r.status, 501, "setupWithLogs must return honest 501: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("NOT_IMPLEMENTED"));

    srv.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn phase4_cluster_and_swarm_security_and_honest_errors() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping phase4_cluster_and_swarm_security_and_honest_errors: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let srv = spawn_server(pool.clone()).await;

    let owner_unverified = seed_user_and_session(
        &pool,
        "u-cs-owner",
        "cs-owner@example.com",
        "org-cs-1",
        "owner",
        "sess-cs-owner-u",
        "tok-cs-owner-u",
        false,
    )
    .await;
    let owner_verified = seed_user_and_session(
        &pool,
        "u-cs-owner",
        "cs-owner@example.com",
        "org-cs-1",
        "owner",
        "sess-cs-owner-v",
        "tok-cs-owner-v",
        true,
    )
    .await;
    let member_cookie = seed_user_and_session(
        &pool,
        "u-cs-member",
        "cs-member@example.com",
        "org-cs-1",
        "member",
        "sess-cs-member",
        "tok-cs-member",
        false,
    )
    .await;
    let _other_owner = seed_user_and_session(
        &pool,
        "u-cs-other",
        "cs-other@example.com",
        "org-cs-2",
        "owner",
        "sess-cs-other",
        "tok-cs-other",
        true,
    )
    .await;

    // Seed SSH key + cross-org server in org-cs-2
    sqlx::query(
        r#"
        INSERT INTO "ssh-key" ("sshKeyId", "name", "privateKey", "publicKey", "createdAt", "organizationId")
        VALUES ('ssh-cs-2', 'Other Key', 'dummy-key', 'ssh-ed25519 AAAA', NOW()::text, 'org-cs-2')
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert ssh key");

    sqlx::query(
        r#"
        INSERT INTO "server" (
            "serverId", "name", "ipAddress", "port", "username", "appName",
            "enableDockerCleanup", "createdAt", "organizationId", "serverStatus",
            "serverType", "command", "sshKeyId"
        )
        VALUES (
            'srv-cs-2', 'Other Server', '10.0.0.99', 22, 'root', 'other-srv',
            true, NOW()::text, 'org-cs-2', 'active'::"serverStatus",
            'deploy'::"serverType", '', 'ssh-cs-2'
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("insert cross-org server");

    // ------------------------------------------------------------------
    // cluster.* RBAC: member must be FORBIDDEN on all 4 procedures
    // ------------------------------------------------------------------
    for proc in ["cluster.getNodes", "cluster.addWorker", "cluster.addManager"] {
        let r = trpc_query(srv.addr, proc, Some(&member_cookie), &[], Some(json!({}))).await;
        assert_eq!(r.status, 403, "member must be forbidden on {proc}: {}", r.raw_body);
        assert_eq!(err_code_of(&r), Some("FORBIDDEN"));
    }

    let r = trpc_mutate(
        srv.addr,
        "cluster.removeWorker",
        Some(&member_cookie),
        json!({ "nodeId": "node123" }),
    )
    .await;
    assert_eq!(r.status, 403, "member must be forbidden on cluster.removeWorker: {}", r.raw_body);
    assert_eq!(err_code_of(&r), Some("FORBIDDEN"));

    // ------------------------------------------------------------------
    // cluster.removeWorker sensitive verification + invalid nodeId rejection
    // ------------------------------------------------------------------
    let r = trpc_mutate(
        srv.addr,
        "cluster.removeWorker",
        Some(&owner_unverified),
        json!({ "nodeId": "node123" }),
    )
    .await;
    assert_eq!(
        r.status, 403,
        "unverified owner must be forbidden on cluster.removeWorker: {}",
        r.raw_body
    );
    assert_eq!(err_message_of(&r), Some("SENSITIVE_VERIFICATION_REQUIRED"));

    for bad_node in ["-flag", "--force", "node;id", "node$(id)", "node`id`", "a/b", ""] {
        let r = trpc_mutate(
            srv.addr,
            "cluster.removeWorker",
            Some(&owner_verified),
            json!({ "nodeId": bad_node }),
        )
        .await;
        assert_eq!(
            r.status, 400,
            "invalid nodeId '{bad_node}' must return 400 on cluster.removeWorker: {}",
            r.raw_body
        );
    }

    // ------------------------------------------------------------------
    // cluster.* cross-org serverId must return NOT_FOUND
    // ------------------------------------------------------------------
    for proc in ["cluster.getNodes", "cluster.addWorker", "cluster.addManager"] {
        let r = trpc_query(
            srv.addr,
            proc,
            Some(&owner_verified),
            &[],
            Some(json!({ "serverId": "srv-cs-2" })),
        )
        .await;
        assert_eq!(
            r.status, 404,
            "cross-org serverId must return 404 on {proc}: {}",
            r.raw_body
        );
        assert_eq!(err_code_of(&r), Some("NOT_FOUND"));
    }

    let r = trpc_mutate(
        srv.addr,
        "cluster.removeWorker",
        Some(&owner_verified),
        json!({ "nodeId": "node123", "serverId": "srv-cs-2" }),
    )
    .await;
    assert_eq!(
        r.status, 404,
        "cross-org serverId must return 404 on cluster.removeWorker: {}",
        r.raw_body
    );
    assert_eq!(err_code_of(&r), Some("NOT_FOUND"));

    // ------------------------------------------------------------------
    // cluster.* honest Swarm-inactive / Docker-unavailable error handling
    // (must NOT fabricate fake nodes or join tokens)
    // ------------------------------------------------------------------
    for proc in ["cluster.getNodes", "cluster.addWorker", "cluster.addManager"] {
        let r = trpc_query(srv.addr, proc, Some(&owner_verified), &[], Some(json!({}))).await;
        assert!(
            matches!(r.status, 400 | 500),
            "expected honest error when Swarm inactive on {proc}, got {}: {}",
            r.status,
            r.raw_body
        );
        assert!(!r.raw_body.contains("SWMTKN-"), "join token must never leak on error");
    }

    // ------------------------------------------------------------------
    // swarm.* RBAC: member must be FORBIDDEN on all 5 procedures
    // ------------------------------------------------------------------
    for (proc, input) in [
        ("swarm.getNodes", json!({})),
        ("swarm.getNodeInfo", json!({ "nodeId": "node123" })),
        ("swarm.getNodeApps", json!({})),
        ("swarm.getAppInfos", json!({ "appName": ["my-app"] })),
        ("swarm.getContainerStats", json!({})),
    ] {
        let r = trpc_query(srv.addr, proc, Some(&member_cookie), &[], Some(input)).await;
        assert_eq!(r.status, 403, "member must be forbidden on {proc}: {}", r.raw_body);
        assert_eq!(err_code_of(&r), Some("FORBIDDEN"));
    }

    // ------------------------------------------------------------------
    // swarm.* cross-org serverId must return NOT_FOUND
    // ------------------------------------------------------------------
    for (proc, input) in [
        ("swarm.getNodes", json!({ "serverId": "srv-cs-2" })),
        ("swarm.getNodeInfo", json!({ "nodeId": "node123", "serverId": "srv-cs-2" })),
        ("swarm.getNodeApps", json!({ "serverId": "srv-cs-2" })),
        ("swarm.getAppInfos", json!({ "appName": ["my-app"], "serverId": "srv-cs-2" })),
        ("swarm.getContainerStats", json!({ "serverId": "srv-cs-2" })),
    ] {
        let r = trpc_query(srv.addr, proc, Some(&owner_verified), &[], Some(input)).await;
        assert_eq!(
            r.status, 404,
            "cross-org serverId must return 404 on {proc}: {}",
            r.raw_body
        );
        assert_eq!(err_code_of(&r), Some("NOT_FOUND"));
    }

    // ------------------------------------------------------------------
    // swarm.* strict validation for nodeId / appName / containerId
    // ------------------------------------------------------------------
    for bad in ["-flag", ";id", "$(id)", "a|b", "a/b", ""] {
        let r = trpc_query(
            srv.addr,
            "swarm.getNodeInfo",
            Some(&owner_verified),
            &[],
            Some(json!({ "nodeId": bad })),
        )
        .await;
        assert_eq!(r.status, 400, "invalid nodeId '{bad}' must return 400: {}", r.raw_body);

        let r = trpc_query(
            srv.addr,
            "swarm.getAppInfos",
            Some(&owner_verified),
            &[],
            Some(json!({ "appName": [bad] })),
        )
        .await;
        assert_eq!(r.status, 400, "invalid appName '{bad}' must return 400: {}", r.raw_body);

        let r = trpc_query(
            srv.addr,
            "swarm.getContainerStats",
            Some(&owner_verified),
            &[],
            Some(json!({ "containerId": bad })),
        )
        .await;
        assert_eq!(
            r.status, 400,
            "invalid containerId '{bad}' must return 400: {}",
            r.raw_body
        );
    }

    // ------------------------------------------------------------------
    // swarm.* honest Swarm-inactive error handling (no fake success stubs)
    // ------------------------------------------------------------------
    for (proc, input) in [
        ("swarm.getNodes", json!({})),
        ("swarm.getNodeInfo", json!({ "nodeId": "node123" })),
        ("swarm.getNodeApps", json!({})),
        ("swarm.getAppInfos", json!({ "appName": ["my-app"] })),
    ] {
        let r = trpc_query(srv.addr, proc, Some(&owner_verified), &[], Some(input)).await;
        assert!(
            matches!(r.status, 400 | 500),
            "expected honest error when Swarm inactive on {proc}, got {}: {}",
            r.status,
            r.raw_body
        );
    }

    // Empty appName list short-circuits safely to []
    let r = trpc_query(
        srv.addr,
        "swarm.getAppInfos",
        Some(&owner_verified),
        &[],
        Some(json!({ "appName": [] })),
    )
    .await;
    assert_eq!(r.status, 200, "empty appName list should return []: {}", r.raw_body);
    assert_eq!(data_of(&r), &json!([]));

    srv.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn ai_and_mcp_routers_end_to_end() {
    use axum::routing::{get, post};
    use axum::Json;

    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping ai_and_mcp_routers_end_to_end: TEST_DATABASE_URL not set");
        return;
    };

    // Start local mock OpenAI-compatible HTTP server.
    let mock_app = axum::Router::new()
        .route(
            "/v1/models",
            get(|| async {
                Json(json!({
                    "object": "list",
                    "data": [
                        { "id": "mock-gpt-4o", "object": "model", "created": 1700000000, "owned_by": "mock" }
                    ]
                }))
            }),
        )
        .route(
            "/v1/chat/completions",
            post(|Json(body): Json<Value>| async move {
                let prompt = body
                    .pointer("/messages/0/content")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let content = if prompt.contains("JSON array") {
                    json!([{
                        "id": "demo-app",
                        "name": "Demo App",
                        "shortDescription": "Demo",
                        "description": "Demo stack",
                        "dockerCompose": "services:\n  web:\n    image: nginx:alpine\n",
                        "envVariables": [],
                        "domains": []
                    }])
                    .to_string()
                } else if prompt.contains("analyzing") {
                    "Summary: All systems healthy.".to_owned()
                } else {
                    "ok".to_owned()
                };
                Json(json!({
                    "choices": [{
                        "message": { "role": "assistant", "content": content }
                    }]
                }))
            }),
        );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock ai");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });
    let mock_base = format!("http://{mock_addr}/v1");

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let srv = spawn_server(pool.clone()).await;

    let owner_verified = seed_user_and_session(
        &pool,
        "ai-owner",
        "owner@ai.test",
        "org-ai-1",
        "owner",
        "sess-ai-owner-v",
        "tok-ai-owner-v",
        true,
    )
    .await;
    let owner_unverified = seed_user_and_session(
        &pool,
        "ai-owner",
        "owner@ai.test",
        "org-ai-1",
        "owner",
        "sess-ai-owner-u",
        "tok-ai-owner-u",
        false,
    )
    .await;
    let member_cookie = seed_user_and_session(
        &pool,
        "ai-member",
        "member@ai.test",
        "org-ai-1",
        "member",
        "sess-ai-member",
        "tok-ai-member",
        true,
    )
    .await;
    let other_cookie = seed_user_and_session(
        &pool,
        "ai-other",
        "other@ai.test",
        "org-ai-2",
        "owner",
        "sess-ai-other",
        "tok-ai-other",
        true,
    )
    .await;

    sqlx::query(r#"DELETE FROM "webServerSettings""#)
        .execute(&pool)
        .await
        .expect("clear seeded webServerSettings");
    sqlx::query(
        r#"
        INSERT INTO "webServerSettings" ("id", "host", "https", "mcpEnabled", "instanceOwnerId", "updated_at")
        VALUES ('ws-ai-mcp', 'dokploy.example.com', true, false, 'ai-owner', NOW())
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed webServerSettings");

    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "organizationId", "env", "createdAt") VALUES ('proj-ai-1', 'AI Proj', 'org-ai-1', '', '2026-01-01T00:00:00Z')"#,
    )
    .execute(&pool)
    .await
    .expect("seed project");
    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "env", "isDefault", "createdAt") VALUES ('env-ai-1', 'production', 'proj-ai-1', '', true, '2026-01-01T00:00:00Z')"#,
    )
    .execute(&pool)
    .await
    .expect("seed environment");

    // ai: member FORBIDDEN & sensitive verification required
    let r = trpc_mutate(
        srv.addr,
        "ai.create",
        Some(&member_cookie),
        json!({
            "name": "Member AI",
            "apiUrl": mock_base,
            "apiKey": "sk-member",
            "model": "mock-gpt-4o",
            "isEnabled": true
        }),
    )
    .await;
    assert_eq!(r.status, 403, "member ai.create must be 403: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "ai.create",
        Some(&owner_unverified),
        json!({
            "name": "Unverified AI",
            "apiUrl": mock_base,
            "apiKey": "sk-unverified",
            "model": "mock-gpt-4o",
            "isEnabled": true
        }),
    )
    .await;
    assert_eq!(r.status, 403, "unverified ai.create must be 403: {}", r.raw_body);
    assert!(r.raw_body.contains("SENSITIVE_VERIFICATION_REQUIRED"), "{}", r.raw_body);

    // ai: SSRF rejection on create
    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://[64:ff9b::169.254.169.254]/v1",
        "http://2852039166/v1",
    ] {
        let r = trpc_mutate(
            srv.addr,
            "ai.create",
            Some(&owner_verified),
            json!({
                "name": "SSRF",
                "apiUrl": bad_url,
                "apiKey": "sk-ssrf",
                "model": "gpt-4o",
                "isEnabled": true
            }),
        )
        .await;
        assert_eq!(r.status, 400, "SSRF URL {bad_url} must be rejected: {}", r.raw_body);
    }

    // ai: CRUD, encryption at rest, masking, no plaintext/ciphertext leak
    let secret_key = "sk-super-secret-ai-key-12345";
    let r = trpc_mutate(
        srv.addr,
        "ai.create",
        Some(&owner_verified),
        json!({
            "name": "Local Mock",
            "apiUrl": mock_base,
            "apiKey": secret_key,
            "model": "mock-gpt-4o",
            "isEnabled": true
        }),
    )
    .await;
    assert_eq!(r.status, 200, "ai.create failed: {}", r.raw_body);
    assert!(!r.raw_body.contains(secret_key), "plaintext leaked on create");
    assert!(!r.raw_body.contains("enc:v1:"), "ciphertext leaked on create");
    let ai_id = data_of(&r)["aiId"].as_str().expect("aiId").to_owned();
    assert_eq!(data_of(&r)["apiKey"], json!("********"));
    assert_eq!(data_of(&r)["hasApiKey"], json!(true));

    let stored_key: String = sqlx::query_scalar(r#"SELECT "apiKey" FROM "ai" WHERE "aiId" = $1"#)
        .bind(&ai_id)
        .fetch_one(&pool)
        .await
        .expect("fetch stored apiKey");
    assert!(stored_key.starts_with("enc:v1:"), "apiKey must be encrypted at rest");
    assert!(!stored_key.contains(secret_key));

    let r = trpc_query(
        srv.addr,
        "ai.one",
        Some(&owner_verified),
        &[],
        Some(json!({ "aiId": ai_id })),
    )
    .await;
    assert_eq!(r.status, 200, "ai.one failed: {}", r.raw_body);
    assert!(!r.raw_body.contains(secret_key));
    assert!(!r.raw_body.contains("enc:v1:"));
    assert_eq!(data_of(&r)["apiKey"], json!("********"));

    let r = trpc_query(srv.addr, "ai.getAll", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "ai.getAll failed: {}", r.raw_body);
    assert!(!r.raw_body.contains(secret_key));
    assert!(!r.raw_body.contains("enc:v1:"));
    let all = data_of(&r).as_array().expect("array");
    assert_eq!(all.len(), 1);
    assert!(all[0].get("apiKey").is_none());
    assert_eq!(all[0]["hasApiKey"], json!(true));

    let r = trpc_query(srv.addr, "ai.getEnabledProviders", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "ai.getEnabledProviders failed: {}", r.raw_body);
    assert_eq!(data_of(&r).as_array().expect("array").len(), 1);

    // Cross-org NOT_FOUND
    let r = trpc_query(srv.addr, "ai.one", Some(&other_cookie), &[], Some(json!({ "aiId": ai_id }))).await;
    assert_eq!(r.status, 404, "cross-org ai.one must be 404: {}", r.raw_body);
    let r = trpc_mutate(srv.addr, "ai.delete", Some(&other_cookie), json!({ "aiId": ai_id })).await;
    assert_eq!(r.status, 404, "cross-org ai.delete must be 404: {}", r.raw_body);

    // mock HTTP: getModels, testConnection, analyzeLogs, suggest
    let r = trpc_query(
        srv.addr,
        "ai.getModels",
        Some(&owner_verified),
        &[],
        Some(json!({ "apiUrl": mock_base, "apiKey": "********", "aiId": ai_id })),
    )
    .await;
    assert_eq!(r.status, 200, "ai.getModels failed: {}", r.raw_body);
    assert_eq!(data_of(&r)[0]["id"], json!("mock-gpt-4o"));

    let r = trpc_mutate(
        srv.addr,
        "ai.testConnection",
        Some(&owner_verified),
        json!({ "apiUrl": mock_base, "apiKey": "********", "model": "mock-gpt-4o", "aiId": ai_id }),
    )
    .await;
    assert_eq!(r.status, 200, "ai.testConnection failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["success"], json!(true));

    let r = trpc_mutate(
        srv.addr,
        "ai.analyzeLogs",
        Some(&owner_verified),
        json!({ "aiId": ai_id, "logs": "INFO server listening on :3000", "context": "runtime" }),
    )
    .await;
    assert_eq!(r.status, 200, "ai.analyzeLogs failed: {}", r.raw_body);
    assert!(data_of(&r)["analysis"].as_str().unwrap().contains("healthy"));

    let r = trpc_mutate(
        srv.addr,
        "ai.suggest",
        Some(&owner_verified),
        json!({ "aiId": ai_id, "input": "deploy nginx" }),
    )
    .await;
    assert_eq!(r.status, 200, "ai.suggest failed: {}", r.raw_body);
    assert_eq!(data_of(&r)[0]["id"], json!("demo-app"));

    // ai.deploy honest 501 NOT_IMPLEMENTED
    let r = trpc_mutate(
        srv.addr,
        "ai.deploy",
        Some(&owner_verified),
        json!({
            "environmentId": "env-ai-1",
            "id": "demo-app",
            "dockerCompose": "services:\n  web:\n    image: nginx:alpine\n",
            "envVariables": "",
            "name": "Demo App",
            "description": "Demo"
        }),
    )
    .await;
    assert_eq!(r.status, 501, "ai.deploy should return 501: {}", r.raw_body);

    // ai.update: changing apiUrl while keeping stored key rejected
    let r = trpc_mutate(
        srv.addr,
        "ai.update",
        Some(&owner_verified),
        json!({ "aiId": ai_id, "apiUrl": "http://127.0.0.1:9999/v1", "apiKey": "********" }),
    )
    .await;
    assert_eq!(r.status, 400, "changing apiUrl without new apiKey must be 400: {}", r.raw_body);

    let r = trpc_mutate(
        srv.addr,
        "ai.update",
        Some(&owner_verified),
        json!({ "aiId": ai_id, "name": "Local Mock Renamed" }),
    )
    .await;
    assert_eq!(r.status, 200, "ai.update failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["name"], json!("Local Mock Renamed"));
    assert_eq!(data_of(&r)["hasApiKey"], json!(true));
    assert!(!r.raw_body.contains(secret_key));
    assert!(!r.raw_body.contains("enc:v1:"));

    // saveCustomProviders / getCustomProviders
    let custom_secret = "sk-custom-provider-secret";
    let r = trpc_mutate(
        srv.addr,
        "ai.saveCustomProviders",
        Some(&owner_unverified),
        json!({ "providers": [{ "name": "Mock", "apiUrl": mock_base, "apiKey": custom_secret }] }),
    )
    .await;
    assert_eq!(r.status, 403, "unverified saveCustomProviders must be 403");

    let r = trpc_mutate(
        srv.addr,
        "ai.saveCustomProviders",
        Some(&owner_verified),
        json!({ "providers": [{ "name": "Mock", "apiUrl": mock_base, "apiKey": custom_secret }] }),
    )
    .await;
    assert_eq!(r.status, 200, "saveCustomProviders failed: {}", r.raw_body);
    assert!(!r.raw_body.contains(custom_secret));
    assert!(!r.raw_body.contains("enc:v1:"));

    let meta: String = sqlx::query_scalar(r#"SELECT "metadata" FROM "organization" WHERE "id" = 'org-ai-1'"#)
        .fetch_one(&pool)
        .await
        .expect("fetch metadata");
    assert!(meta.contains("enc:v1:"), "custom provider key must be encrypted");
    assert!(!meta.contains(custom_secret));

    let r = trpc_query(srv.addr, "ai.getCustomProviders", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "getCustomProviders failed: {}", r.raw_body);
    assert!(!r.raw_body.contains(custom_secret));
    assert!(!r.raw_body.contains("enc:v1:"));

    let r = trpc_mutate(srv.addr, "ai.delete", Some(&owner_verified), json!({ "aiId": ai_id })).await;
    assert_eq!(r.status, 200, "ai.delete failed: {}", r.raw_body);
    assert_eq!(data_of(&r), &json!(true));

    // mcp: settings, updateSettings, client, connections, revokeConnection
    let r = trpc_query(srv.addr, "mcp.settings", Some(&member_cookie), &[], None).await;
    assert_eq!(r.status, 403, "non-owner mcp.settings must be 403: {}", r.raw_body);

    let r = trpc_query(srv.addr, "mcp.settings", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "mcp.settings failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["enabled"], json!(false));
    assert_eq!(data_of(&r)["url"], json!("https://dokploy.example.com/api/mcp"));

    let r = trpc_mutate(srv.addr, "mcp.updateSettings", Some(&owner_unverified), json!({ "enabled": true })).await;
    assert_eq!(r.status, 403, "unverified mcp.updateSettings must be 403");

    let r = trpc_mutate(srv.addr, "mcp.updateSettings", Some(&owner_verified), json!({ "enabled": true })).await;
    assert_eq!(r.status, 200, "mcp.updateSettings failed: {}", r.raw_body);

    let oauth_secret = "oauth-client-secret-never-leak";
    let oauth_access = "oat-access-token-never-leak";
    let oauth_refresh = "oat-refresh-token-never-leak";
    sqlx::query(
        r#"
        INSERT INTO "oauth_client" ("id", "client_id", "client_secret", "name", "uri", "redirect_uris")
        VALUES ('oc-1', 'client-123', $1, 'Claude Desktop', 'https://claude.ai', ARRAY['https://claude.ai/cb'])
        "#,
    )
    .bind(oauth_secret)
    .execute(&pool)
    .await
    .expect("seed oauth_client");
    sqlx::query(
        r#"
        INSERT INTO "oauth_consent" ("id", "client_id", "user_id", "reference_id", "scopes", "created_at")
        VALUES ('consent-1', 'client-123', 'ai-owner', 'org-ai-1', ARRAY['dokploy'], NOW())
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed oauth_consent");
    sqlx::query(
        r#"
        INSERT INTO "oauth_access_token" ("id", "token", "client_id", "user_id", "reference_id", "scopes")
        VALUES ('oat-1', $1, 'client-123', 'ai-owner', 'org-ai-1', ARRAY['dokploy'])
        "#,
    )
    .bind(oauth_access)
    .execute(&pool)
    .await
    .expect("seed oauth_access_token");
    sqlx::query(
        r#"
        INSERT INTO "oauth_refresh_token" ("id", "token", "client_id", "user_id", "reference_id", "scopes")
        VALUES ('ort-1', $1, 'client-123', 'ai-owner', 'org-ai-1', ARRAY['offline_access'])
        "#,
    )
    .bind(oauth_refresh)
    .execute(&pool)
    .await
    .expect("seed oauth_refresh_token");

    let r = trpc_query(srv.addr, "mcp.client", Some(&owner_verified), &[], Some(json!({ "clientId": "client-123" }))).await;
    assert_eq!(r.status, 200, "mcp.client failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["name"], json!("Claude Desktop"));
    assert!(!r.raw_body.contains(oauth_secret), "client_secret leaked!");

    let r = trpc_query(srv.addr, "mcp.connections", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "mcp.connections failed: {}", r.raw_body);
    assert!(!r.raw_body.contains(oauth_access), "access token leaked!");
    assert!(!r.raw_body.contains(oauth_refresh), "refresh token leaked!");
    assert!(!r.raw_body.contains(oauth_secret), "client_secret leaked!");
    let conns = data_of(&r).as_array().expect("connections array");
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0]["id"], json!("consent-1"));

    let r = trpc_mutate(srv.addr, "mcp.revokeConnection", Some(&owner_unverified), json!({ "id": "consent-1" })).await;
    assert_eq!(r.status, 403, "unverified revokeConnection must be 403");

    let r = trpc_mutate(srv.addr, "mcp.revokeConnection", Some(&member_cookie), json!({ "id": "consent-1" })).await;
    assert_eq!(r.status, 404, "other user revokeConnection must be 404");

    let r = trpc_mutate(srv.addr, "mcp.revokeConnection", Some(&owner_verified), json!({ "id": "consent-1" })).await;
    assert_eq!(r.status, 200, "mcp.revokeConnection failed: {}", r.raw_body);

    let access_left: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "oauth_access_token" WHERE "id" = 'oat-1'"#)
        .fetch_one(&pool)
        .await
        .expect("count access tokens");
    let refresh_left: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "oauth_refresh_token" WHERE "id" = 'ort-1'"#)
        .fetch_one(&pool)
        .await
        .expect("count refresh tokens");
    assert_eq!(access_left, 0);
    assert_eq!(refresh_left, 0);

    mock_handle.abort();
    srv.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn sandbox_router_rbac_isolation_and_path_safety() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            eprintln!("skipping sandbox_router_rbac_isolation_and_path_safety (TEST_DATABASE_URL unset)");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let srv = spawn_server(pool.clone()).await;

    let owner_verified = seed_user_and_session(
        &pool,
        "sb-owner",
        "sb-owner@example.com",
        "org-sb-1",
        "owner",
        "sess-sb-owner-v",
        "tok-sb-owner-v",
        true,
    )
    .await;
    let owner_unverified = seed_user_and_session(
        &pool,
        "sb-owner",
        "sb-owner@example.com",
        "org-sb-1",
        "owner",
        "sess-sb-owner-u",
        "tok-sb-owner-u",
        false,
    )
    .await;
    let member_cookie = seed_user_and_session(
        &pool,
        "sb-member",
        "sb-member@example.com",
        "org-sb-1",
        "member",
        "sess-sb-member",
        "tok-sb-member",
        true,
    )
    .await;
    let other_org_owner = seed_user_and_session(
        &pool,
        "sb-other",
        "sb-other@example.com",
        "org-sb-2",
        "owner",
        "sess-sb-other",
        "tok-sb-other",
        true,
    )
    .await;

    // Seed a server in org-sb-2 for cross-org serverId checks.
    sqlx::query(
        r#"
        INSERT INTO "server" ("serverId", "name", "appName", "ipAddress", "port", "username", "organizationId", "createdAt", "enableDockerCleanup", "serverStatus", "serverType")
        VALUES ('srv-sb-other', 'Other Server', 'other-server', '10.0.0.2', 22, 'root', 'org-sb-2', NOW()::text, false, 'active'::"serverStatus", 'deploy'::"serverType")
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed other org server");

    let secret_env = "SANDBOX_SECRET_TOKEN=super-secret-value-999";
    let enc_env = srv._services.cipher.encrypt(secret_env).expect("encrypt env");

    // Seed sandboxes in org-sb-1 (running with container, error without container, expired running).
    let now_str = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO "sandbox" ("sandboxId", "name", "organizationId", "image", "containerId", "status", "deadlineAt", "expiresAt", "envVars", "createdAt")
        VALUES
            ('sb-run-1', 'Running Sandbox', 'org-sb-1', 'ubuntu:24.04', 'ctr-123', 'running'::"sandboxStatus", NOW() + interval '1 hour', NOW() + interval '30 minutes', $1, $2),
            ('sb-err-1', 'Error Sandbox', 'org-sb-1', 'alpine:3.20', NULL, 'error'::"sandboxStatus", NOW() + interval '1 hour', NULL, $1, $2),
            ('sb-exp-1', 'Expired Sandbox', 'org-sb-1', 'alpine:3.20', NULL, 'running'::"sandboxStatus", NOW() + interval '1 hour', NOW() - interval '10 seconds', $1, $2),
            ('sb-other-1', 'Other Org Sandbox', 'org-sb-2', 'alpine:3.20', NULL, 'error'::"sandboxStatus", NOW() + interval '1 hour', NULL, $1, $2)
        "#,
    )
    .bind(&enc_env)
    .bind(&now_str)
    .execute(&pool)
    .await
    .expect("seed sandboxes");

    // 1. sandbox.templates
    let r = trpc_query(srv.addr, "sandbox.templates", Some(&member_cookie), &[], None).await;
    assert_eq!(r.status, 403, "member sandbox.templates must be 403");
    let r = trpc_query(srv.addr, "sandbox.templates", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "sandbox.templates failed: {}", r.raw_body);
    let templates = data_of(&r).as_array().expect("templates array");
    assert_eq!(templates.len(), 11);
    assert!(templates.iter().any(|t| t["name"] == "python"));

    // 2. sandbox.list — org isolation + never leaks envVars
    let r = trpc_query(srv.addr, "sandbox.list", Some(&member_cookie), &[], None).await;
    assert_eq!(r.status, 403, "member sandbox.list must be 403");
    let r = trpc_query(srv.addr, "sandbox.list", Some(&owner_verified), &[], None).await;
    assert_eq!(r.status, 200, "sandbox.list failed: {}", r.raw_body);
    assert!(!r.raw_body.contains("envVars"), "envVars key must not appear");
    assert!(!r.raw_body.contains("super-secret-value-999"), "secret env leaked");
    assert!(!r.raw_body.contains("enc:v1:"), "ciphertext env leaked");
    let list = data_of(&r).as_array().expect("list array");
    assert_eq!(list.len(), 3);

    // Cross-org serverId filter returns 404
    let r = trpc_query(
        srv.addr,
        "sandbox.list",
        Some(&owner_verified),
        &[],
        Some(json!({ "serverId": "srv-sb-other" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org serverId must be 404: {}", r.raw_body);

    // 3. sandbox.one — cross-org 404, expired settles to killed, never leaks envVars
    let r = trpc_query(
        srv.addr,
        "sandbox.one",
        Some(&owner_verified),
        &[],
        Some(json!({ "sandboxId": "sb-other-1" })),
    )
    .await;
    assert_eq!(r.status, 404, "cross-org sandbox.one must be 404");

    let r = trpc_query(
        srv.addr,
        "sandbox.one",
        Some(&owner_verified),
        &[],
        Some(json!({ "sandboxId": "sb-exp-1" })),
    )
    .await;
    assert_eq!(r.status, 200, "sandbox.one failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["status"], json!("killed"));
    assert!(!r.raw_body.contains("envVars"));
    assert!(!r.raw_body.contains("enc:v1:"));

    // 4. sandbox.create — RBAC, sensitive verification, validation, cross-org serverId, honest 501
    let r = trpc_mutate(srv.addr, "sandbox.create", Some(&member_cookie), json!({ "template": "base" })).await;
    assert_eq!(r.status, 403, "member sandbox.create must be 403");
    let r = trpc_mutate(srv.addr, "sandbox.create", Some(&owner_unverified), json!({ "template": "base" })).await;
    assert_eq!(r.status, 403, "unverified sandbox.create must be 403");
    let r = trpc_mutate(srv.addr, "sandbox.create", Some(&owner_verified), json!({})).await;
    assert_eq!(r.status, 400, "missing template/image must be 400");
    let r = trpc_mutate(srv.addr, "sandbox.create", Some(&owner_verified), json!({ "template": "base", "workdir": "/home/../etc" })).await;
    assert_eq!(r.status, 400, "traversal workdir must be 400");
    let r = trpc_mutate(srv.addr, "sandbox.create", Some(&owner_verified), json!({ "template": "base", "serverId": "srv-sb-other" })).await;
    assert_eq!(r.status, 404, "cross-org serverId must be 404");
    let r = trpc_mutate(srv.addr, "sandbox.create", Some(&owner_verified), json!({ "template": "base", "name": "test-sb" })).await;
    assert_eq!(r.status, 501, "sandbox.create without runtime must be 501: {}", r.raw_body);

    // 5. sandbox.exec / listFiles / readFile / writeFile / setTimeout — RBAC, traversal, cross-org, precondition, 501
    let r = trpc_mutate(srv.addr, "sandbox.exec", Some(&member_cookie), json!({ "sandboxId": "sb-run-1", "cmd": "echo hi" })).await;
    assert_eq!(r.status, 403);
    let r = trpc_query(srv.addr, "sandbox.listFiles", Some(&member_cookie), &[], Some(json!({ "sandboxId": "sb-run-1" }))).await;
    assert_eq!(r.status, 403);
    let r = trpc_query(srv.addr, "sandbox.readFile", Some(&member_cookie), &[], Some(json!({ "sandboxId": "sb-run-1", "path": "/home/user/a" }))).await;
    assert_eq!(r.status, 403);
    let r = trpc_mutate(srv.addr, "sandbox.writeFile", Some(&member_cookie), json!({ "sandboxId": "sb-run-1", "path": "/home/user/a", "content": "hi" })).await;
    assert_eq!(r.status, 403);
    let r = trpc_mutate(srv.addr, "sandbox.setTimeout", Some(&member_cookie), json!({ "sandboxId": "sb-run-1", "timeoutMs": 60000 })).await;
    assert_eq!(r.status, 403);

    // Path traversal rejections
    for bad_path in ["../../etc/passwd", "/home/../etc/passwd", "/tmp/evil\0name", "relative/path"] {
        let r = trpc_query(srv.addr, "sandbox.listFiles", Some(&owner_verified), &[], Some(json!({ "sandboxId": "sb-run-1", "path": bad_path }))).await;
        assert_eq!(r.status, 400, "listFiles must reject {bad_path}: {}", r.raw_body);
        let r = trpc_query(srv.addr, "sandbox.readFile", Some(&owner_verified), &[], Some(json!({ "sandboxId": "sb-run-1", "path": bad_path }))).await;
        assert_eq!(r.status, 400, "readFile must reject {bad_path}: {}", r.raw_body);
        let r = trpc_mutate(srv.addr, "sandbox.writeFile", Some(&owner_verified), json!({ "sandboxId": "sb-run-1", "path": bad_path, "content": "x" })).await;
        assert_eq!(r.status, 400, "writeFile must reject {bad_path}: {}", r.raw_body);
    }

    // Cross-org 404
    let r = trpc_mutate(srv.addr, "sandbox.exec", Some(&other_org_owner), json!({ "sandboxId": "sb-run-1", "cmd": "id" })).await;
    assert_eq!(r.status, 404);
    let r = trpc_mutate(srv.addr, "sandbox.setTimeout", Some(&other_org_owner), json!({ "sandboxId": "sb-run-1", "timeoutMs": 60000 })).await;
    assert_eq!(r.status, 404);

    // Non-running sandbox => 412 PRECONDITION_FAILED
    let r = trpc_mutate(srv.addr, "sandbox.exec", Some(&owner_verified), json!({ "sandboxId": "sb-err-1", "cmd": "id" })).await;
    assert_eq!(r.status, 412);

    // Running sandbox => honest 501 NOT_IMPLEMENTED (no fake output)
    let r = trpc_mutate(srv.addr, "sandbox.exec", Some(&owner_verified), json!({ "sandboxId": "sb-run-1", "cmd": "id" })).await;
    assert_eq!(r.status, 501);
    let r = trpc_query(srv.addr, "sandbox.listFiles", Some(&owner_verified), &[], Some(json!({ "sandboxId": "sb-run-1", "path": "/home/user" }))).await;
    assert_eq!(r.status, 501);
    let r = trpc_query(srv.addr, "sandbox.readFile", Some(&owner_verified), &[], Some(json!({ "sandboxId": "sb-run-1", "path": "/home/user/test.txt" }))).await;
    assert_eq!(r.status, 501);
    let r = trpc_mutate(srv.addr, "sandbox.writeFile", Some(&owner_verified), json!({ "sandboxId": "sb-run-1", "path": "/home/user/test.txt", "content": "hello" })).await;
    assert_eq!(r.status, 501);
    let r = trpc_mutate(srv.addr, "sandbox.setTimeout", Some(&owner_verified), json!({ "sandboxId": "sb-run-1", "timeoutMs": 60000 })).await;
    assert_eq!(r.status, 501);

    // 6. sandbox.kill & sandbox.remove
    let r = trpc_mutate(srv.addr, "sandbox.kill", Some(&member_cookie), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 403);
    let r = trpc_mutate(srv.addr, "sandbox.kill", Some(&owner_unverified), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 403);
    let r = trpc_mutate(srv.addr, "sandbox.kill", Some(&other_org_owner), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 404);
    let r = trpc_mutate(srv.addr, "sandbox.kill", Some(&owner_verified), json!({ "sandboxId": "sb-run-1" })).await;
    assert_eq!(r.status, 501, "live container kill must return 501 without runtime");
    let r = trpc_mutate(srv.addr, "sandbox.kill", Some(&owner_verified), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 200, "containerless sandbox kill failed: {}", r.raw_body);
    assert_eq!(data_of(&r)["status"], json!("killed"));
    assert!(!r.raw_body.contains("envVars"));

    let r = trpc_mutate(srv.addr, "sandbox.remove", Some(&member_cookie), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 403);
    let r = trpc_mutate(srv.addr, "sandbox.remove", Some(&owner_unverified), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 403);
    let r = trpc_mutate(srv.addr, "sandbox.remove", Some(&other_org_owner), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 404);
    let r = trpc_mutate(srv.addr, "sandbox.remove", Some(&owner_verified), json!({ "sandboxId": "sb-run-1" })).await;
    assert_eq!(r.status, 501, "live container remove must return 501 without runtime");
    let r = trpc_mutate(srv.addr, "sandbox.remove", Some(&owner_verified), json!({ "sandboxId": "sb-err-1" })).await;
    assert_eq!(r.status, 200, "containerless sandbox remove failed: {}", r.raw_body);
    assert_eq!(data_of(&r), &json!(true));

    srv.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
