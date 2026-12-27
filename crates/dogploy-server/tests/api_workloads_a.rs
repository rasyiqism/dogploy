use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{Duration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher, ENCRYPTION_PREFIX};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::api::{build_trpc_router, AppServices};
use dogploy_server::{build_app, AppState};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodSet};
use serde_json::{json, Value};
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "api-workloads-a-test-secret-do-not-use-in-prod-0123456789abcdef";
const TEST_PASS: &str = "Str0ng!Pass#2026";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n";
const KEY_PEM_2: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASD\n-----END PRIVATE KEY-----\n";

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
    let db_name = format!("dogploy_api_wl_a_{}_{}", std::process::id(), nanos);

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
    .expect("reconnect admin pool");
    sqlx::query(&format!(
        r#"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid()"#
    ))
    .execute(&admin_pool)
    .await
    .ok();
    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("drop temp database");
    admin_pool.close().await;
}

async fn spawn_test_server(
    pool: PgPool,
    base_dir: PathBuf,
) -> (String, Arc<AppServices>, tokio::task::JoinHandle<()>) {
    let secrets = resolve_secrets(
        |k| match k {
            "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
            _ => None,
        },
        false,
    )
    .expect("secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));
    let ssh = SshPool::new(SshPoolConfig::default());
    let queue = DeploymentQueue::new(
        Arc::new(|_| 1),
        Arc::new(|_| Box::pin(async { Err("unused in test".to_owned()) })),
    );
    let services = Arc::new(AppServices::new(
        pool,
        cipher,
        ssh,
        None,
        queue,
        auth,
        BasePaths::new(base_dir),
        false,
    ));
    let trpc = Arc::new(build_trpc_router(Arc::clone(&services)));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(
        Arc::clone(&services),
        trpc,
        None,
        "127.0.0.1".to_owned(),
        addr.port(),
    );
    let app = build_app(state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    (format!("127.0.0.1:{}", addr.port()), services, handle)
}

async fn send_raw(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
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
        .expect("http header separator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("http status");
    let body = raw[split + 4..].to_vec();
    RawResponse { status, body }
}

async fn trpc_query(
    addr: &str,
    path: &str,
    input: Option<Value>,
    cookie: &str,
) -> RawResponse {
    let uri = match input {
        Some(v) => {
            let wrapped = json!({ "json": v }).to_string();
            let encoded = urlencoding::encode(&wrapped);
            format!("/api/trpc/{path}?input={encoded}")
        }
        None => format!("/api/trpc/{path}"),
    };
    send_raw(addr, "GET", &uri, &[("cookie", cookie)], None).await
}

async fn trpc_mutation(
    addr: &str,
    path: &str,
    input: Value,
    cookie: &str,
) -> RawResponse {
    let uri = format!("/api/trpc/{path}");
    let body = json!({ "json": input }).to_string();
    send_raw(
        addr,
        "POST",
        &uri,
        &[("cookie", cookie), ("content-type", "application/json")],
        Some(&body),
    )
    .await
}

struct SeededUser {
    cookie: String,
}

async fn seed_org(pool: &PgPool, org_id: &str, name: &str, owner_id: &str) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id") VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind(org_id)
    .bind(name)
    .bind(format!("slug-{org_id}"))
    .bind(now)
    .bind(owner_id)
    .execute(pool)
    .await
    .expect("insert org");
}

async fn seed_user_row(pool: &PgPool, user_id: &str, email: &str, is_admin: bool) {
    let now = Utc::now().naive_utc();
    let pw_hash = hash_password(TEST_PASS).expect("hash password");

    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "createdAt", "created_at",
            "email", "email_verified", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, 'Test', 'User', $2, $3, $4, true, $3, $5, false)
        "#,
    )
    .bind(user_id)
    .bind(Utc::now().to_rfc3339())
    .bind(now)
    .bind(email)
    .bind(if is_admin { "admin" } else { "user" })
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"
        INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
        VALUES ($1, $2, 'credential', $2, $3, $4, $4)
        "#,
    )
    .bind(format!("acc-{user_id}"))
    .bind(user_id)
    .bind(pw_hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert account");
}

async fn seed_membership_and_session(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    role: &str,
) -> SeededUser {
    let now = Utc::now().naive_utc();

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
        VALUES ($1, $2, $3, $4, $5, true)
        "#,
    )
    .bind(format!("mem-{user_id}-{org_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert member");

    let token = format!("tok-{user_id}-{org_id}");
    let expires_at = (Utc::now() + Duration::hours(2)).naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
        VALUES ($1, $2, $3, $4, $4, $5, $6)
        "#,
    )
    .bind(format!("sess-{user_id}-{org_id}"))
    .bind(expires_at)
    .bind(&token)
    .bind(now)
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(&token, TEST_SECRET);
    let encoded = urlencoding::encode(&signed);
    SeededUser {
        cookie: format!("{SESSION_COOKIE_NAME}={encoded}"),
    }
}

async fn seed_server(pool: &PgPool, server_id: &str, org_id: &str, name: &str) {
    sqlx::query(
        r#"
        INSERT INTO "server" ("serverId", "name", "ipAddress", "port", "username", "appName", "createdAt", "organizationId")
        VALUES ($1, $2, '10.0.0.42', 22, 'root', $3, $4, $5)
        "#,
    )
    .bind(server_id)
    .bind(name)
    .bind(format!("srv-{server_id}"))
    .bind(Utc::now().to_rfc3339())
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert server");
}

async fn seed_application(
    pool: &PgPool,
    org_id: &str,
    project_id: &str,
    env_id: &str,
    app_id: &str,
    app_name: &str,
) {
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId") VALUES ($1, $2, $3, $4)"#,
    )
    .bind(project_id)
    .bind(format!("proj-{project_id}"))
    .bind(&now)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "createdAt", "projectId") VALUES ($1, 'production', $2, $3)"#,
    )
    .bind(env_id)
    .bind(&now)
    .bind(project_id)
    .execute(pool)
    .await
    .expect("insert environment");

    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "createdAt", "environmentId") VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind(app_id)
    .bind(format!("app-{app_id}"))
    .bind(app_name)
    .bind(&now)
    .bind(env_id)
    .execute(pool)
    .await
    .expect("insert application");
}

async fn run_all_tests(pool: PgPool, base_dir: PathBuf) {
    let (addr, services, handle) = spawn_test_server(pool.clone(), base_dir.clone()).await;

    seed_user_row(&pool, "owner-a", "a@example.com", true).await;
    seed_user_row(&pool, "owner-b", "b@example.com", true).await;
    seed_user_row(&pool, "member-a", "ma@example.com", false).await;
    seed_org(&pool, "org-a", "Org A", "owner-a").await;
    seed_org(&pool, "org-b", "Org B", "owner-b").await;
    let owner_a = seed_membership_and_session(&pool, "owner-a", "org-a", "owner").await;
    let owner_b = seed_membership_and_session(&pool, "owner-b", "org-b", "owner").await;
    let member_a = seed_membership_and_session(&pool, "member-a", "org-a", "member").await;

    seed_server(&pool, "srv-b", "org-b", "Org B Server").await;
    seed_application(&pool, "org-a", "proj-a", "env-a", "app-a", "demo-app-a").await;
    seed_application(&pool, "org-b", "proj-b", "env-b", "app-b", "demo-app-b").await;

    // =========================================================================
    // 1. CERTIFICATES (5 procedures)
    // =========================================================================

    // Validation: path traversal, leading dash, NUL byte
    for bad_name in ["../evil", "-evil", "bad/name", "bad\0name", ""] {
        let res = trpc_mutation(
            &addr,
            "certificates.create",
            json!({
                "name": bad_name,
                "certificateData": CERT_PEM,
                "privateKey": KEY_PEM,
            }),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "bad cert name {bad_name:?}");
    }

    // Validation: cross-org serverId rejected
    let res = trpc_mutation(
        &addr,
        "certificates.create",
        json!({
            "name": "cross-org-srv",
            "certificateData": CERT_PEM,
            "privateKey": KEY_PEM,
            "serverId": "srv-b",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Member without certificate permission denied
    let res = trpc_query(&addr, "certificates.all", None, &member_a.cookie).await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Create valid certificate in org-a
    let res = trpc_mutation(
        &addr,
        "certificates.create",
        json!({
            "name": "wildcard-example",
            "certificateData": CERT_PEM,
            "privateKey": KEY_PEM,
            "certificatePath": "wildcard-example",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create cert failed: {}", res.text());
    let created = res.trpc_data();
    let cert_id = created["certificateId"].as_str().expect("certificateId").to_owned();
    assert!(created.get("privateKey").is_none(), "create must NOT return privateKey");
    assert!(!res.text().contains(KEY_PEM), "create leaked plaintext key");
    assert!(!res.text().contains(ENCRYPTION_PREFIX), "create leaked ciphertext");

    // Verify privateKey is encrypted with enc:v1: in DB
    let db_key: String = sqlx::query_scalar(
        r#"SELECT "privateKey" FROM "certificate" WHERE "certificateId" = $1"#,
    )
    .bind(&cert_id)
    .fetch_one(&pool)
    .await
    .expect("fetch db key");
    assert!(
        db_key.starts_with(ENCRYPTION_PREFIX),
        "DB privateKey must start with {ENCRYPTION_PREFIX}, got {db_key}"
    );
    assert_eq!(services.cipher.decrypt(&db_key).expect("decrypt"), KEY_PEM);

    // Verify local cert file written inside temp BasePaths
    let key_file = base_dir
        .join("traefik/dynamic/certificates/wildcard-example/privkey.key");
    assert!(key_file.exists(), "expected privkey.key at {}", key_file.display());

    // certificates.all must NOT leak privateKey
    let res = trpc_query(&addr, "certificates.all", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200);
    let list = res.trpc_data();
    let arr = list.as_array().expect("array");
    assert_eq!(arr.len(), 1);
    assert!(arr[0].get("privateKey").is_none(), "all must NOT return privateKey");
    assert!(!res.text().contains(ENCRYPTION_PREFIX));

    // certificates.one must NOT leak privateKey
    let res = trpc_query(
        &addr,
        "certificates.one",
        Some(json!({ "certificateId": cert_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    let one = res.trpc_data();
    assert!(one.get("privateKey").is_none(), "one must NOT return privateKey");
    assert_eq!(one["name"], "wildcard-example");

    // Cross-org denial on one, update, remove
    let res = trpc_query(
        &addr,
        "certificates.one",
        Some(json!({ "certificateId": cert_id })),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "certificates.update",
        json!({ "certificateId": cert_id, "name": "hijacked" }),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "certificates.remove",
        json!({ "certificateId": cert_id }),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Update certificate + re-encrypt new privateKey
    let res = trpc_mutation(
        &addr,
        "certificates.update",
        json!({
            "certificateId": cert_id,
            "name": "wildcard-updated",
            "privateKey": KEY_PEM_2,
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "update cert failed: {}", res.text());
    let updated = res.trpc_data();
    assert_eq!(updated["name"], "wildcard-updated");
    assert!(updated.get("privateKey").is_none(), "update must NOT return privateKey");
    let db_key2: String = sqlx::query_scalar(
        r#"SELECT "privateKey" FROM "certificate" WHERE "certificateId" = $1"#,
    )
    .bind(&cert_id)
    .fetch_one(&pool)
    .await
    .expect("fetch db key 2");
    assert!(db_key2.starts_with(ENCRYPTION_PREFIX));
    assert_eq!(services.cipher.decrypt(&db_key2).expect("decrypt 2"), KEY_PEM_2);

    // Remove certificate
    let res = trpc_mutation(
        &addr,
        "certificates.remove",
        json!({ "certificateId": cert_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data(), Value::Bool(true));

    // =========================================================================
    // 2. REDIRECTS (4 procedures)
    // =========================================================================

    // Validation: empty / control chars rejected
    for (rx, rep) in [("", "https://example.com"), ("^/(.*)", "https://evil\n.com"), ("a\0b", "https://example.com")] {
        let res = trpc_mutation(
            &addr,
            "redirects.create",
            json!({
                "regex": rx,
                "replacement": rep,
                "permanent": true,
                "applicationId": "app-a",
            }),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "bad redirect ({rx:?}, {rep:?})");
    }

    // Cross-org create denied
    let res = trpc_mutation(
        &addr,
        "redirects.create",
        json!({
            "regex": "^http://(.*)",
            "replacement": "https://${1}",
            "permanent": true,
            "applicationId": "app-b",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Restricted member denied
    let res = trpc_mutation(
        &addr,
        "redirects.create",
        json!({
            "regex": "^http://(.*)",
            "replacement": "https://${1}",
            "permanent": true,
            "applicationId": "app-a",
        }),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Create redirect
    let res = trpc_mutation(
        &addr,
        "redirects.create",
        json!({
            "regex": "^https://www\\.(.*)",
            "replacement": "https://${1}",
            "permanent": true,
            "applicationId": "app-a",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create redirect failed: {}", res.text());
    assert_eq!(res.trpc_data(), Value::Bool(true));

    let redirect_id: String = sqlx::query_scalar(
        r#"SELECT "redirectId" FROM "redirect" WHERE "applicationId" = 'app-a' LIMIT 1"#,
    )
    .fetch_one(&pool)
    .await
    .expect("redirect id");

    // Read redirect
    let res = trpc_query(
        &addr,
        "redirects.one",
        Some(json!({ "redirectId": redirect_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["permanent"], Value::Bool(true));

    // Cross-org one/update/delete denied
    assert_eq!(
        trpc_query(
            &addr,
            "redirects.one",
            Some(json!({ "redirectId": redirect_id })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "redirects.update",
            json!({ "redirectId": redirect_id, "permanent": false }),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "redirects.delete",
            json!({ "redirectId": redirect_id }),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Update redirect
    let res = trpc_mutation(
        &addr,
        "redirects.update",
        json!({
            "redirectId": redirect_id,
            "regex": "^/old/(.*)",
            "replacement": "/new/${1}",
            "permanent": false,
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["permanent"], Value::Bool(false));

    // Delete redirect
    let res = trpc_mutation(
        &addr,
        "redirects.delete",
        json!({ "redirectId": redirect_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);

    // =========================================================================
    // 3. SECURITY (4 procedures)
    // =========================================================================

    // Validation: bad username / password
    for (u, p) in [("", "secret"), ("bad:user", "secret"), ("bad user", "secret"), ("good", ""), ("good", "pw\0bad")] {
        let res = trpc_mutation(
            &addr,
            "security.create",
            json!({ "username": u, "password": p, "applicationId": "app-a" }),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "bad security ({u:?}, {p:?})");
    }

    // Cross-org create denied
    assert_eq!(
        trpc_mutation(
            &addr,
            "security.create",
            json!({ "username": "admin", "password": "secret-value", "applicationId": "app-b" }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Create security entry
    let raw_pw = "UltraSecretBasicAuth#99";
    let res = trpc_mutation(
        &addr,
        "security.create",
        json!({
            "username": "alice",
            "password": raw_pw,
            "applicationId": "app-a",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create security failed: {}", res.text());
    assert_eq!(res.trpc_data(), Value::Bool(true));

    // Duplicate username for same app rejected
    let dup = trpc_mutation(
        &addr,
        "security.create",
        json!({
            "username": "alice",
            "password": "other-password",
            "applicationId": "app-a",
        }),
        &owner_a.cookie,
    )
    .await;
    assert!(
        matches!(dup.trpc_error_code().as_str(), "BAD_REQUEST" | "CONFLICT"),
        "expected duplicate error, got {}",
        dup.text()
    );

    let row = sqlx::query(
        r#"SELECT "securityId", "password" FROM "security" WHERE "applicationId" = 'app-a' AND "username" = 'alice'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("security row");
    let sec_id: String = row.get("securityId");
    let stored_pw: String = row.get("password");
    assert_ne!(stored_pw, raw_pw, "security.password MUST NOT be stored in plaintext");
    assert!(
        stored_pw.starts_with("$2"),
        "security.password should be bcrypt hash, got {stored_pw}"
    );

    // Traefik middleware file synced
    let mw_file = base_dir.join("traefik/dynamic/middlewares.yml");
    assert!(mw_file.exists(), "expected middlewares.yml at {}", mw_file.display());
    let mw_content = std::fs::read_to_string(&mw_file).expect("read middlewares.yml");
    assert!(mw_content.contains("auth-demo-app-a"));
    assert!(!mw_content.contains(raw_pw), "middlewares.yml must NEVER contain plaintext password");

    // security.one must NOT leak password
    let res = trpc_query(
        &addr,
        "security.one",
        Some(json!({ "securityId": sec_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res.trpc_data().get("password").is_none(), "one must NOT return password");
    assert!(!res.text().contains(raw_pw));
    assert!(!res.text().contains(&stored_pw));

    // Cross-org denied
    assert_eq!(
        trpc_query(
            &addr,
            "security.one",
            Some(json!({ "securityId": sec_id })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "security.update",
            json!({ "securityId": sec_id, "username": "mallory" }),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "security.delete",
            json!({ "securityId": sec_id }),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Update security entry
    let res = trpc_mutation(
        &addr,
        "security.update",
        json!({
            "securityId": sec_id,
            "username": "alice-v2",
            "password": "NewSecretBasicAuth#100",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res.trpc_data().get("password").is_none(), "update must NOT return password");
    assert_eq!(res.trpc_data()["username"], "alice-v2");

    // Delete security entry
    let res = trpc_mutation(
        &addr,
        "security.delete",
        json!({ "securityId": sec_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res.trpc_data().get("password").is_none(), "delete must NOT return password");

    // =========================================================================
    // 4. PORT (4 procedures)
    // =========================================================================

    // Invalid ports
    for (pub_p, tgt_p) in [(0, 80), (-1, 80), (65536, 80), (80, 0), (80, 70000)] {
        let res = trpc_mutation(
            &addr,
            "port.create",
            json!({
                "publishedPort": pub_p,
                "targetPort": tgt_p,
                "protocol": "tcp",
                "publishMode": "host",
                "applicationId": "app-a",
            }),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "bad ports ({pub_p}, {tgt_p})");
    }

    // Invalid protocol & publishMode
    assert_eq!(
        trpc_mutation(
            &addr,
            "port.create",
            json!({
                "publishedPort": 8080,
                "targetPort": 80,
                "protocol": "sctp",
                "applicationId": "app-a",
            }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "BAD_REQUEST"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "port.create",
            json!({
                "publishedPort": 8080,
                "targetPort": 80,
                "protocol": "tcp",
                "publishMode": "bridge",
                "applicationId": "app-a",
            }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "BAD_REQUEST"
    );

    // Cross-org create denied
    assert_eq!(
        trpc_mutation(
            &addr,
            "port.create",
            json!({
                "publishedPort": 8080,
                "targetPort": 80,
                "protocol": "tcp",
                "applicationId": "app-b",
            }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Create valid port
    let res = trpc_mutation(
        &addr,
        "port.create",
        json!({
            "publishedPort": 8080,
            "targetPort": 3000,
            "protocol": "tcp",
            "publishMode": "ingress",
            "applicationId": "app-a",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create port failed: {}", res.text());
    let created_port = res.trpc_data();
    let port_id = created_port["portId"].as_str().expect("portId").to_owned();
    assert_eq!(created_port["publishedPort"], 8080);
    assert_eq!(created_port["targetPort"], 3000);
    assert_eq!(created_port["protocol"], "tcp");
    assert_eq!(created_port["publishMode"], "ingress");

    // Read port
    let res = trpc_query(
        &addr,
        "port.one",
        Some(json!({ "portId": port_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["portId"], port_id);

    // Cross-org denied on one/update/delete
    assert_eq!(
        trpc_query(
            &addr,
            "port.one",
            Some(json!({ "portId": port_id })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "port.update",
            json!({ "portId": port_id, "publishedPort": 9090 }),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "port.delete",
            json!({ "portId": port_id }),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Update port
    let res = trpc_mutation(
        &addr,
        "port.update",
        json!({
            "portId": port_id,
            "publishedPort": 8443,
            "targetPort": 443,
            "protocol": "udp",
            "publishMode": "host",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    let updated_port = res.trpc_data();
    assert_eq!(updated_port["publishedPort"], 8443);
    assert_eq!(updated_port["targetPort"], 443);
    assert_eq!(updated_port["protocol"], "udp");
    assert_eq!(updated_port["publishMode"], "host");

    // Delete port
    let res = trpc_mutation(
        &addr,
        "port.delete",
        json!({ "portId": port_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);

    // =========================================================================
    // 5. MOUNTS (7 procedures)
    // =========================================================================

    // Seed compose services for org-a and org-b
    let now_str = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "compose" ("composeId", "name", "appName", "createdAt", "environmentId") VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind("cmp-a")
    .bind("compose-a")
    .bind("demo-cmp-a")
    .bind(&now_str)
    .bind("env-a")
    .execute(&pool)
    .await
    .expect("insert compose a");
    sqlx::query(
        r#"INSERT INTO "compose" ("composeId", "name", "appName", "createdAt", "environmentId") VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind("cmp-b")
    .bind("compose-b")
    .bind("demo-cmp-b")
    .bind(&now_str)
    .bind("env-b")
    .execute(&pool)
    .await
    .expect("insert compose b");

    // Cross-org mounts.create denied
    assert_eq!(
        trpc_mutation(
            &addr,
            "mounts.create",
            json!({
                "type": "volume",
                "volumeName": "data",
                "mountPath": "/data",
                "serviceId": "app-b",
                "serviceType": "application",
            }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Restricted member denied
    assert_eq!(
        trpc_mutation(
            &addr,
            "mounts.create",
            json!({
                "type": "volume",
                "volumeName": "data",
                "mountPath": "/data",
                "serviceId": "app-a",
                "serviceType": "application",
            }),
            &member_a.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Create valid volume mount on app-a
    let res = trpc_mutation(
        &addr,
        "mounts.create",
        json!({
            "type": "volume",
            "volumeName": "app_a_data",
            "mountPath": "/var/data",
            "serviceId": "app-a",
            "serviceType": "application",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create mount failed: {}", res.text());
    let mount_id = res.trpc_data()["mountId"].as_str().expect("mountId").to_owned();

    // mounts.listByServiceId
    let res = trpc_query(
        &addr,
        "mounts.listByServiceId",
        Some(json!({ "serviceId": "app-a", "serviceType": "application" })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data().as_array().expect("arr").len(), 1);

    // Cross-org listByServiceId denied
    assert_eq!(
        trpc_query(
            &addr,
            "mounts.listByServiceId",
            Some(json!({ "serviceId": "app-a", "serviceType": "application" })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // mounts.one & cross-org denied
    let res = trpc_query(
        &addr,
        "mounts.one",
        Some(json!({ "mountId": mount_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["volumeName"], "app_a_data");

    assert_eq!(
        trpc_query(
            &addr,
            "mounts.one",
            Some(json!({ "mountId": mount_id })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // mounts.update
    let res = trpc_mutation(
        &addr,
        "mounts.update",
        json!({ "mountId": mount_id, "mountPath": "/var/data2" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["mountPath"], "/var/data2");

    // mounts.allNamedByApplicationId (returns [] when no docker client in test)
    let res = trpc_query(
        &addr,
        "mounts.allNamedByApplicationId",
        Some(json!({ "applicationId": "app-a" })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res.trpc_data().is_array());

    // Cross-org allNamedByApplicationId denied
    assert_eq!(
        trpc_query(
            &addr,
            "mounts.allNamedByApplicationId",
            Some(json!({ "applicationId": "app-a" })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // mounts.readFileContent: write legitimate file inside app-a/files
    let app_files_dir = base_dir.join("applications/demo-app-a/files");
    std::fs::create_dir_all(&app_files_dir).expect("create app files dir");
    std::fs::write(app_files_dir.join("config.yml"), "hello: world\n").expect("write config.yml");

    let res = trpc_mutation(
        &addr,
        "mounts.create",
        json!({
            "type": "file",
            "filePath": "config.yml",
            "content": "hello: world\n",
            "mountPath": "/app/config.yml",
            "serviceId": "app-a",
            "serviceType": "application",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create file mount failed: {}", res.text());
    let file_mount_id = res.trpc_data()["mountId"].as_str().expect("mountId").to_owned();

    let res = trpc_query(
        &addr,
        "mounts.readFileContent",
        Some(json!({ "mountId": file_mount_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data(), Value::String("hello: world\n".to_owned()));

    // mounts.create rejects raw NUL byte in filePath before DB insert
    assert_eq!(
        trpc_mutation(
            &addr,
            "mounts.create",
            json!({
                "type": "file",
                "filePath": "bad\0file.txt",
                "mountPath": "/app/bad",
                "serviceId": "app-a",
                "serviceType": "application",
            }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "BAD_REQUEST"
    );

    // mounts.readFileContent: reject traversal, %00, %2e%2e, mixed %2e. / .%2e
    for (idx, bad_path) in [
        "../secret.txt",
        "sub/../../secret.txt",
        "bad%00file.txt",
        "%2e%2e/secret.txt",
        "%2e./secret.txt",
        ".%2e/secret.txt",
        "%2E%2E%2Fsecret.txt",
    ]
    .iter()
    .enumerate()
    {
        let bad_id = format!("bad-mnt-{idx}");
        sqlx::query(
            r#"
            INSERT INTO "mount" ("mountId", "type", "filePath", "mountPath", "serviceType", "applicationId")
            VALUES ($1, 'file', $2, '/app/x', 'application', 'app-a')
            "#,
        )
        .bind(&bad_id)
        .bind(*bad_path)
        .execute(&pool)
        .await
        .expect("insert bad mount");

        let res = trpc_query(
            &addr,
            "mounts.readFileContent",
            Some(json!({ "mountId": bad_id })),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "expected BAD_REQUEST for traversal filePath {bad_path:?}, got {}",
            res.text()
        );
    }

    // mounts.readFileContent: reject symlink escape outside app files dir
    #[cfg(unix)]
    {
        let outside_file = base_dir.join("outside-secret.txt");
        std::fs::write(&outside_file, "TOP_SECRET").expect("write outside secret");
        let link_path = app_files_dir.join("escape-link.txt");
        let _ = std::fs::remove_file(&link_path);
        std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");

        sqlx::query(
            r#"
            INSERT INTO "mount" ("mountId", "type", "filePath", "mountPath", "serviceType", "applicationId")
            VALUES ('sym-mnt', 'file', 'escape-link.txt', '/app/escape', 'application', 'app-a')
            "#,
        )
        .execute(&pool)
        .await
        .expect("insert symlink mount");

        let res = trpc_query(
            &addr,
            "mounts.readFileContent",
            Some(json!({ "mountId": "sym-mnt" })),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "expected BAD_REQUEST for symlink escape, got {}",
            res.text()
        );
        assert!(!res.text().contains("TOP_SECRET"));
    }

    // mounts.remove
    let res = trpc_mutation(
        &addr,
        "mounts.remove",
        json!({ "mountId": mount_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);

    // =========================================================================
    // 6. DOMAIN (11 procedures) with Traefik YAML sync + SSH mock
    // =========================================================================

    // Traefik rule-injection protection on host & path
    for bad_host in [
        "a.com`) || PathPrefix(`/",
        "evil.com\nHost(`x`)",
        "bad host.com",
        "bad\"quote.com",
        "bad\\slash.com",
        "bad'single.com",
        "bad\0.com",
        "-leading-dash.com",
    ] {
        let res = trpc_mutation(
            &addr,
            "domain.create",
            json!({
                "host": bad_host,
                "port": 3000,
                "path": "/",
                "applicationId": "app-a",
            }),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "expected BAD_REQUEST for injected host {bad_host:?}, got {}",
            res.text()
        );
    }

    for bad_path in [
        "/`) || Host(`evil.com",
        "/foo\nbar",
        "/foo bar",
        "/foo`bar",
        "/../etc",
        "noslash",
    ] {
        let res = trpc_mutation(
            &addr,
            "domain.create",
            json!({
                "host": "safe.example.com",
                "port": 3000,
                "path": bad_path,
                "applicationId": "app-a",
            }),
            &owner_a.cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "expected BAD_REQUEST for injected path {bad_path:?}, got {}",
            res.text()
        );
    }

    // No Traefik YAML should have been written by rejected inputs
    let app_traefik_yml = base_dir.join("traefik/dynamic/demo-app-a.yml");
    assert!(!app_traefik_yml.exists(), "rejected domain inputs must not write YAML");

    // Cross-org domain.create denied
    assert_eq!(
        trpc_mutation(
            &addr,
            "domain.create",
            json!({ "host": "evil.example.com", "applicationId": "app-b" }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Create valid local app domain (forwardAuthEnabled must be forced false)
    let res = trpc_mutation(
        &addr,
        "domain.create",
        json!({
            "host": "app-a.example.com",
            "port": 8080,
            "path": "/api",
            "https": true,
            "certificateType": "letsencrypt",
            "forwardAuthEnabled": true,
            "applicationId": "app-a",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create domain failed: {}", res.text());
    let created_domain = res.trpc_data();
    let domain_id = created_domain["domainId"].as_str().expect("domainId").to_owned();
    assert_eq!(created_domain["forwardAuthEnabled"], Value::Bool(false));

    // Verify local Traefik dynamic YAML written by dogploy-traefik
    assert!(app_traefik_yml.exists(), "expected Traefik YAML at {}", app_traefik_yml.display());
    let yml_content = std::fs::read_to_string(&app_traefik_yml).expect("read traefik yml");
    assert!(yml_content.contains("Host(`app-a.example.com`) && PathPrefix(`/api`)"), "yml: {yml_content}");
    assert!(yml_content.contains("http://demo-app-a:8080"), "yml: {yml_content}");

    // domain.byApplicationId
    let res = trpc_query(
        &addr,
        "domain.byApplicationId",
        Some(json!({ "applicationId": "app-a" })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data().as_array().expect("arr").len(), 1);

    // domain.byComposeId
    let res = trpc_mutation(
        &addr,
        "domain.create",
        json!({
            "host": "cmp-a.example.com",
            "composeId": "cmp-a",
            "domainType": "compose",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    let res = trpc_query(
        &addr,
        "domain.byComposeId",
        Some(json!({ "composeId": "cmp-a" })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data().as_array().expect("arr").len(), 1);

    // domain.one & cross-org denied
    assert_eq!(
        trpc_query(
            &addr,
            "domain.one",
            Some(json!({ "domainId": domain_id })),
            &owner_a.cookie,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        trpc_query(
            &addr,
            "domain.one",
            Some(json!({ "domainId": domain_id })),
            &owner_b.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // domain.update rejects rule injection
    assert_eq!(
        trpc_mutation(
            &addr,
            "domain.update",
            json!({
                "domainId": domain_id,
                "host": "ok.com`) || Host(`pwn",
            }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "BAD_REQUEST"
    );

    // domain.update valid change updates Traefik YAML
    let res = trpc_mutation(
        &addr,
        "domain.update",
        json!({
            "domainId": domain_id,
            "host": "updated-a.example.com",
            "port": 9000,
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    let yml_updated = std::fs::read_to_string(&app_traefik_yml).expect("read updated yml");
    assert!(yml_updated.contains("Host(`updated-a.example.com`)"), "yml: {yml_updated}");
    assert!(yml_updated.contains("http://demo-app-a:9000"), "yml: {yml_updated}");

    // domain.toggleEnable disables router and removes local YAML
    let res = trpc_mutation(
        &addr,
        "domain.toggleEnable",
        json!({ "domainId": domain_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["enabled"], Value::Bool(false));
    assert!(!app_traefik_yml.exists(), "disabled domain should remove empty app YAML");

    // Re-enable restores YAML
    let res = trpc_mutation(
        &addr,
        "domain.toggleEnable",
        json!({ "domainId": domain_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["enabled"], Value::Bool(true));
    assert!(app_traefik_yml.exists());

    // domain.restriction
    let res = trpc_query(&addr, "domain.restriction", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data(), Value::Null);

    // domain.generateDomain & domain.canGenerateTraefikMeDomains
    let res = trpc_mutation(
        &addr,
        "domain.generateDomain",
        json!({ "appName": "demo-app-a" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res.trpc_data().as_str().expect("str").contains("traefik.me"));

    // Cross-org serverId denied on canGenerateTraefikMeDomains
    assert_eq!(
        trpc_query(
            &addr,
            "domain.canGenerateTraefikMeDomains",
            Some(json!({ "serverId": "srv-b" })),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // domain.validateDomain rejects injection host
    assert_eq!(
        trpc_mutation(
            &addr,
            "domain.validateDomain",
            json!({ "domain": "bad`) || Host(`x" }),
            &owner_a.cookie,
        )
        .await
        .trpc_error_code(),
        "BAD_REQUEST"
    );

    // Remote Traefik YAML sync via in-process russh::server using exec_with_stdin
    let (ssh_port, ssh_key_pem, ssh_commands, ssh_stdins) = start_recording_ssh_server().await;
    let enc_key = services.cipher.encrypt(&ssh_key_pem).expect("encrypt ssh key");
    let now_s = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "ssh-key" ("sshKeyId", "name", "privateKey", "publicKey", "createdAt", "organizationId") VALUES ('ssh-a', 'key-a', $1, 'ssh-ed25519 AAAA', $2, 'org-a')"#,
    )
    .bind(&enc_key)
    .bind(&now_s)
    .execute(&pool)
    .await
    .expect("insert ssh key");
    sqlx::query(
        r#"INSERT INTO "server" ("serverId", "name", "ipAddress", "port", "username", "appName", "createdAt", "organizationId", "sshKeyId") VALUES ('srv-a', 'Org A Server', '127.0.0.1', $1, 'root', 'srv-a', $2, 'org-a', 'ssh-a')"#,
    )
    .bind(i32::from(ssh_port))
    .bind(&now_s)
    .execute(&pool)
    .await
    .expect("insert server a");
    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "createdAt", "environmentId", "serverId") VALUES ('app-remote', 'remote-app', 'demo-remote-app', $1, 'env-a', 'srv-a')"#,
    )
    .bind(&now_s)
    .execute(&pool)
    .await
    .expect("insert remote app");

    let res = trpc_mutation(
        &addr,
        "domain.create",
        json!({
            "host": "remote.example.com",
            "port": 4000,
            "applicationId": "app-remote",
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "create remote domain failed: {}", res.text());
    let cmds = ssh_commands.lock().unwrap().clone();
    let stdins = ssh_stdins.lock().unwrap().clone();
    assert!(
        cmds.iter().any(|c| c.contains("demo-remote-app.yml")),
        "expected SSH command targeting demo-remote-app.yml, got {cmds:?}"
    );
    assert!(
        stdins.iter().any(|s| s.contains("Host(`remote.example.com`)")),
        "expected Traefik YAML sent via SSH stdin, got {stdins:?}"
    );

    // domain.delete removes local YAML
    let res = trpc_mutation(
        &addr,
        "domain.delete",
        json!({ "domainId": domain_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(!app_traefik_yml.exists(), "deleted last domain should remove YAML");

    test_deployment_and_rollback(
        &addr,
        &pool,
        &base_dir,
        &ssh_commands,
        &owner_a.cookie,
        &owner_b.cookie,
        &member_a.cookie,
    )
    .await;

    test_patch_router(
        &addr,
        &pool,
        &base_dir,
        &owner_a.cookie,
        &owner_b.cookie,
        &member_a.cookie,
    )
    .await;

    handle.abort();
}

async fn test_patch_router(
    addr: &str,
    pool: &PgPool,
    base_dir: &std::path::Path,
    owner_a_cookie: &str,
    owner_b_cookie: &str,
    member_a_cookie: &str,
) {
    // Prepare a real local patch repo for app-a ("demo-app-a") with:
    // - normal file src/index.ts
    // - nested dir src/utils/helper.ts
    // - symlink to an outside secret file
    // - symlink loop pointing back to repo root
    let repo_dir = base_dir
        .join("patch-repos")
        .join("application")
        .join("demo-app-a");
    std::fs::create_dir_all(repo_dir.join("src/utils")).expect("create repo dirs");
    std::fs::write(repo_dir.join("src/index.ts"), "export const ok = true;\n")
        .expect("write index.ts");
    std::fs::write(
        repo_dir.join("src/utils/helper.ts"),
        "export const help = 1;\n",
    )
    .expect("write helper.ts");

    let outside_secret = base_dir.join("outside-secret.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE").expect("write outside secret");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, repo_dir.join("leak.txt"))
            .expect("create symlink escape file");
        std::os::unix::fs::symlink(&repo_dir, repo_dir.join("loop-dir"))
            .expect("create symlink loop dir");
    }

    // -------------------------------------------------------------------------
    // 1. Path traversal, NUL, encoded traversal, leading slash rejections
    // -------------------------------------------------------------------------
    let bad_paths = [
        "",
        "../secret",
        "src/../../secret",
        "%2e%2e/secret",
        "%2E%2E/secret",
        "%2e./secret",
        ".%2e/secret",
        "/etc/passwd",
        "src/bad\0file.ts",
        "src\\..\\secret",
    ];

    for bad in bad_paths {
        let res = trpc_mutation(
            addr,
            "patch.create",
            json!({
                "filePath": bad,
                "content": "x",
                "type": "update",
                "applicationId": "app-a",
            }),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "patch.create must reject {bad:?}, got {}",
            res.text()
        );

        let res = trpc_query(
            addr,
            "patch.readRepoFile",
            Some(json!({
                "id": "app-a",
                "type": "application",
                "filePath": bad,
            })),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "patch.readRepoFile must reject {bad:?}, got {}",
            res.text()
        );

        let res = trpc_mutation(
            addr,
            "patch.saveFileAsPatch",
            json!({
                "id": "app-a",
                "type": "application",
                "filePath": bad,
                "content": "x",
            }),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "patch.saveFileAsPatch must reject {bad:?}, got {}",
            res.text()
        );

        let res = trpc_mutation(
            addr,
            "patch.markFileForDeletion",
            json!({
                "id": "app-a",
                "type": "application",
                "filePath": bad,
            }),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "patch.markFileForDeletion must reject {bad:?}, got {}",
            res.text()
        );

        if !bad.is_empty() {
            let res = trpc_query(
                addr,
                "patch.readRepoDirectories",
                Some(json!({
                    "id": "app-a",
                    "type": "application",
                    "repoPath": bad,
                })),
                owner_a_cookie,
            )
            .await;
            assert_eq!(
                res.trpc_error_code(),
                "BAD_REQUEST",
                "patch.readRepoDirectories must reject {bad:?}, got {}",
                res.text()
            );
        }
    }

    // -------------------------------------------------------------------------
    // 2. Symlink loop & symlink escape protection
    // -------------------------------------------------------------------------
    let res = trpc_query(
        addr,
        "patch.readRepoDirectories",
        Some(json!({
            "id": "app-a",
            "type": "application",
            "repoPath": "",
        })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(
        res.status,
        200,
        "readRepoDirectories failed: {}",
        res.text()
    );
    let tree_text = res.text();
    assert!(tree_text.contains("index.ts"), "expected index.ts in {tree_text}");
    assert!(tree_text.contains("helper.ts"), "expected helper.ts in {tree_text}");
    #[cfg(unix)]
    {
        assert!(
            !tree_text.contains("leak.txt"),
            "symlink file must be skipped in directory traversal: {tree_text}"
        );
        assert!(
            !tree_text.contains("loop-dir"),
            "symlink dir must be skipped to prevent symlink loops: {tree_text}"
        );

        let res = trpc_query(
            addr,
            "patch.readRepoFile",
            Some(json!({
                "id": "app-a",
                "type": "application",
                "filePath": "leak.txt",
            })),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "symlink escape readRepoFile must fail: {}",
            res.text()
        );
        assert!(!res.text().contains("TOP_SECRET_OUTSIDE"));
    }

    // Valid repo file read
    let res = trpc_query(
        addr,
        "patch.readRepoFile",
        Some(json!({
            "id": "app-a",
            "type": "application",
            "filePath": "src/index.ts",
        })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "readRepoFile failed: {}", res.text());
    assert_eq!(res.trpc_data().as_str(), Some("export const ok = true;\n"));

    // -------------------------------------------------------------------------
    // 3. Cross-org isolation & RBAC
    // -------------------------------------------------------------------------
    assert_eq!(
        trpc_mutation(
            addr,
            "patch.create",
            json!({
                "filePath": "a.txt",
                "content": "hello",
                "applicationId": "app-b",
            }),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_query(
            addr,
            "patch.byEntityId",
            Some(json!({ "id": "app-b", "type": "application" })),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_query(
            addr,
            "patch.readRepoDirectories",
            Some(json!({ "id": "app-b", "type": "application", "repoPath": "" })),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_query(
            addr,
            "patch.readRepoFile",
            Some(json!({ "id": "app-b", "type": "application", "filePath": "README.md" })),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            addr,
            "patch.ensureRepo",
            json!({ "id": "app-b", "type": "application" }),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            addr,
            "patch.cleanPatchRepos",
            json!({ "serverId": "srv-b" }),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // Restricted member denied
    assert_eq!(
        trpc_query(
            addr,
            "patch.byEntityId",
            Some(json!({ "id": "app-a", "type": "application" })),
            member_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );
    assert_eq!(
        trpc_mutation(
            addr,
            "patch.cleanPatchRepos",
            json!({}),
            member_a_cookie,
        )
        .await
        .trpc_error_code(),
        "FORBIDDEN"
    );

    // -------------------------------------------------------------------------
    // 4. Full CRUD lifecycle
    // -------------------------------------------------------------------------
    let res = trpc_mutation(
        addr,
        "patch.create",
        json!({
            "filePath": "src/index.ts",
            "content": "export const patched = true;\n",
            "type": "update",
            "applicationId": "app-a",
        }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "patch.create failed: {}", res.text());
    let created = res.trpc_data();
    let patch_id = created["patchId"].as_str().expect("patchId").to_owned();
    assert_eq!(created["enabled"], Value::Bool(true));

    // readRepoFile prefers saved patch content when present
    let res = trpc_query(
        addr,
        "patch.readRepoFile",
        Some(json!({
            "id": "app-a",
            "type": "application",
            "filePath": "src/index.ts",
        })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data().as_str(), Some("export const patched = true;\n"));

    // Cross-org denied on one/update/toggleEnabled/delete
    for (kind, path, payload) in [
        ("q", "patch.one", json!({ "patchId": patch_id })),
        ("m", "patch.update", json!({ "patchId": patch_id, "content": "hijack" })),
        ("m", "patch.toggleEnabled", json!({ "patchId": patch_id, "enabled": false })),
        ("m", "patch.delete", json!({ "patchId": patch_id })),
    ] {
        let r = if kind == "q" {
            trpc_query(addr, path, Some(payload), owner_b_cookie).await
        } else {
            trpc_mutation(addr, path, payload, owner_b_cookie).await
        };
        assert_eq!(r.trpc_error_code(), "FORBIDDEN", "{path} cross-org must be FORBIDDEN");
    }

    // one
    let res = trpc_query(
        addr,
        "patch.one",
        Some(json!({ "patchId": patch_id })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["filePath"], "src/index.ts");

    // byEntityId
    let res = trpc_query(
        addr,
        "patch.byEntityId",
        Some(json!({ "id": "app-a", "type": "application" })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data().as_array().expect("arr").len(), 1);

    // toggleEnabled
    let res = trpc_mutation(
        addr,
        "patch.toggleEnabled",
        json!({ "patchId": patch_id, "enabled": false }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["enabled"], Value::Bool(false));

    // update (reject traversal too, normalize trailing newline)
    assert_eq!(
        trpc_mutation(
            addr,
            "patch.update",
            json!({ "patchId": patch_id, "filePath": "../escape.ts" }),
            owner_a_cookie,
        )
        .await
        .trpc_error_code(),
        "BAD_REQUEST"
    );
    let res = trpc_mutation(
        addr,
        "patch.update",
        json!({ "patchId": patch_id, "content": "export const v2 = true;" }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["content"], "export const v2 = true;\n");

    // saveFileAsPatch (create new + update existing)
    let res = trpc_mutation(
        addr,
        "patch.saveFileAsPatch",
        json!({
            "id": "app-a",
            "type": "application",
            "filePath": "src/new.ts",
            "content": "export const created = 1;",
            "patchType": "create",
        }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "saveFileAsPatch create failed: {}", res.text());
    let saved_id = res.trpc_data()["patchId"].as_str().expect("saved patchId").to_owned();

    let res = trpc_mutation(
        addr,
        "patch.saveFileAsPatch",
        json!({
            "id": "app-a",
            "type": "application",
            "filePath": "src/new.ts",
            "content": "export const created = 2;",
            "patchType": "update",
        }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data()["patchId"], saved_id);
    assert_eq!(res.trpc_data()["type"], "update");

    // markFileForDeletion
    let res = trpc_mutation(
        addr,
        "patch.markFileForDeletion",
        json!({
            "id": "app-a",
            "type": "application",
            "filePath": "src/obsolete.ts",
        }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "markFileForDeletion failed: {}", res.text());
    assert_eq!(res.trpc_data()["type"], "delete");
    let del_mark_id = res.trpc_data()["patchId"].as_str().expect("del_mark_id").to_owned();

    // readRepoFile on delete patch returns fallback message when absent from repo
    let res = trpc_query(
        addr,
        "patch.readRepoFile",
        Some(json!({
            "id": "app-a",
            "type": "application",
            "filePath": "src/obsolete.ts",
        })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(
        res.trpc_data().as_str(),
        Some("(File not found in repo - will be removed if it exists)")
    );

    // delete
    for id in [&patch_id, &saved_id, &del_mark_id] {
        let res = trpc_mutation(
            addr,
            "patch.delete",
            json!({ "patchId": id }),
            owner_a_cookie,
        )
        .await;
        assert_eq!(res.status, 200, "patch.delete failed: {}", res.text());
    }
    let count: i64 = sqlx::query_scalar(
        r#"SELECT count(*) FROM "patch" WHERE "applicationId" = 'app-a'"#,
    )
    .fetch_one(pool)
    .await
    .expect("count patches");
    assert_eq!(count, 0);

    // cleanPatchRepos removes local repos inside base_dir/patch-repos
    let res = trpc_mutation(
        addr,
        "patch.cleanPatchRepos",
        json!({}),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.trpc_data(), Value::Bool(true));
    assert!(!repo_dir.exists(), "cleanPatchRepos should remove repo dir");
}

async fn test_deployment_and_rollback(
    addr: &str,
    pool: &PgPool,
    base_dir: &std::path::Path,
    ssh_commands: &Arc<Mutex<Vec<String>>>,
    owner_a_cookie: &str,
    owner_b_cookie: &str,
    member_a_cookie: &str,
) {
    let now_s = Utc::now().to_rfc3339();
    let logs_dir = base_dir.join("logs");
    std::fs::create_dir_all(logs_dir.join("demo-app-a")).expect("create logs dir");
    let valid_log_path = logs_dir.join("demo-app-a/dep-a.log");
    let log_content: String = (1..=20)
        .map(|i| format!("line-{i}\n"))
        .collect();
    std::fs::write(&valid_log_path, &log_content).expect("write valid log");

    let outside_secret = base_dir.join("outside-secret.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_DATA\n").expect("write outside secret");

    #[cfg(unix)]
    let symlink_log_path = logs_dir.join("demo-app-a/symlink-escape.log");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, &symlink_log_path).expect("create symlink");

    // Seed compose services in org-a and org-b
    sqlx::query(
        r#"INSERT INTO "compose" ("composeId", "name", "appName", "createdAt", "environmentId") VALUES ('cmp-dep-a', 'Compose A', 'demo-cmp-dep-a', $1, 'env-a')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert compose a");
    sqlx::query(
        r#"INSERT INTO "compose" ("composeId", "name", "appName", "createdAt", "environmentId") VALUES ('cmp-dep-b', 'Compose B', 'demo-cmp-dep-b', $1, 'env-b')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert compose b");

    // Seed deployments
    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "applicationId") VALUES ('dep-a1', 'Deploy A1', 'done', $1, $2, 'app-a')"#,
    )
    .bind(valid_log_path.to_string_lossy().as_ref())
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert dep-a1");

    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "composeId") VALUES ('dep-cmp-a', 'Compose Deploy A', 'done', '', $1, 'cmp-dep-a')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert dep-cmp-a");

    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "serverId") VALUES ('dep-srv-a', 'Server Deploy A', 'done', '', $1, 'srv-a')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert dep-srv-a");

    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "applicationId") VALUES ('dep-b1', 'Deploy B1', 'done', '', $1, 'app-b')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert dep-b1");

    // Traversal / symlink / encoding test deployments
    let bad_paths = [
        ("dep-trav-raw", "../outside-secret.txt"),
        ("dep-trav-pct", "%2e%2e/outside-secret.txt"),
        ("dep-trav-mix1", "%2e./outside-secret.txt"),
        ("dep-trav-mix2", ".%2e/outside-secret.txt"),
        ("dep-trav-nul", "demo-app-a/dep-a.log\0.txt"),
        ("dep-trav-abs", outside_secret.to_str().unwrap()),
    ];
    for (dep_id, bad_path) in bad_paths {
        // Note: Postgres rejects literal NUL in text columns, so test NUL via a different marker if insert fails
        if bad_path.contains('\0') {
            continue;
        }
        sqlx::query(
            r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "applicationId") VALUES ($1, 'Bad Path', 'done', $2, $3, 'app-a')"#,
        )
        .bind(dep_id)
        .bind(bad_path)
        .bind(&now_s)
        .execute(pool)
        .await
        .expect("insert bad path dep");
    }

    #[cfg(unix)]
    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "applicationId") VALUES ('dep-trav-sym', 'Symlink Escape', 'done', $1, $2, 'app-a')"#,
    )
    .bind(symlink_log_path.to_string_lossy().as_ref())
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert symlink dep");

    // Seed running deployment with remote server for killProcess test
    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "pid", "createdAt", "applicationId") VALUES ('dep-kill-bad-pid', 'Bad PID', 'running', '', '123; id', $1, 'app-a')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert bad pid dep");

    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "pid", "createdAt", "applicationId") VALUES ('dep-kill-remote', 'Remote Kill', 'running', '', '4242', $1, 'app-remote')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert remote kill dep");

    // Seed rollback for dep-a1
    sqlx::query(
        r#"INSERT INTO "rollback" ("rollbackId", "deploymentId", "image", "createdAt", "fullContext") VALUES ('rb-a1', 'dep-a1', 'demo-app-a:v1', $1, '{"secret":"should-not-leak"}'::jsonb)"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert rb-a1");

    // Seed rollback with null fullContext
    sqlx::query(
        r#"INSERT INTO "rollback" ("rollbackId", "deploymentId", "image", "createdAt", "fullContext") VALUES ('rb-no-ctx', 'dep-a1', 'demo-app-a:v2', $1, NULL)"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert rb-no-ctx");

    // 1. deployment.all & cross-org isolation
    let res = trpc_query(
        addr,
        "deployment.all",
        Some(json!({ "applicationId": "app-a" })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "deployment.all failed: {}", res.text());
    let list = res.trpc_data();
    let arr = list.as_array().expect("array");
    assert!(arr.iter().any(|d| d["deploymentId"] == "dep-a1"));
    // Must NOT leak rollback.fullContext
    for item in arr {
        if let Some(rb) = item.get("rollback").and_then(Value::as_object) {
            assert!(!rb.contains_key("fullContext"), "fullContext must not be returned");
        }
    }

    let res = trpc_query(
        addr,
        "deployment.all",
        Some(json!({ "applicationId": "app-a" })),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN", "org-b cannot read org-a app deployments");

    // Member without accessedServices cannot read app-a deployments
    let res = trpc_query(
        addr,
        "deployment.all",
        Some(json!({ "applicationId": "app-a" })),
        member_a_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // 2. deployment.allByCompose
    let res = trpc_query(
        addr,
        "deployment.allByCompose",
        Some(json!({ "composeId": "cmp-dep-a" })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["deploymentId"] == "dep-cmp-a"));
    let res = trpc_query(
        addr,
        "deployment.allByCompose",
        Some(json!({ "composeId": "cmp-dep-a" })),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // 3. deployment.allByServer
    let res = trpc_query(
        addr,
        "deployment.allByServer",
        Some(json!({ "serverId": "srv-a" })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["deploymentId"] == "dep-srv-a"));
    let res = trpc_query(
        addr,
        "deployment.allByServer",
        Some(json!({ "serverId": "srv-a" })),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // 4. deployment.allByType
    let res = trpc_query(
        addr,
        "deployment.allByType",
        Some(json!({ "id": "app-a", "type": "application" })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    assert!(res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["deploymentId"] == "dep-a1"));
    let res = trpc_query(
        addr,
        "deployment.allByType",
        Some(json!({ "id": "app-b", "type": "application" })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // 5. deployment.allCentralized
    let res = trpc_query(addr, "deployment.allCentralized", None, owner_a_cookie).await;
    assert_eq!(res.status, 200);
    let cent = res.trpc_data();
    let cent_arr = cent.as_array().unwrap();
    assert!(cent_arr.iter().any(|d| d["deploymentId"] == "dep-a1"));
    assert!(cent_arr.iter().any(|d| d["deploymentId"] == "dep-cmp-a"));
    assert!(cent_arr.iter().any(|d| d["deploymentId"] == "dep-srv-a"));
    assert!(
        !cent_arr.iter().any(|d| d["deploymentId"] == "dep-b1"),
        "allCentralized must not leak org-b deployments"
    );

    // 6. deployment.readLogs: valid tail read + path traversal / symlink confinement + cross-org
    let res = trpc_query(
        addr,
        "deployment.readLogs",
        Some(json!({ "deploymentId": "dep-a1", "tail": 5 })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "readLogs failed: {}", res.text());
    let text = res.trpc_data().as_str().expect("string").to_owned();
    assert!(text.contains("line-20"));
    assert!(text.contains("line-16"));
    assert!(!text.contains("line-10\n"), "tail=5 must bound output");

    let res = trpc_query(
        addr,
        "deployment.readLogs",
        Some(json!({ "deploymentId": "dep-a1", "tail": 5 })),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    for dep_id in [
        "dep-trav-raw",
        "dep-trav-pct",
        "dep-trav-mix1",
        "dep-trav-mix2",
        "dep-trav-abs",
    ] {
        let res = trpc_query(
            addr,
            "deployment.readLogs",
            Some(json!({ "deploymentId": dep_id })),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "expected BAD_REQUEST for path traversal {dep_id}, got {}",
            res.text()
        );
    }

    #[cfg(unix)]
    {
        let res = trpc_query(
            addr,
            "deployment.readLogs",
            Some(json!({ "deploymentId": "dep-trav-sym" })),
            owner_a_cookie,
        )
        .await;
        assert_eq!(
            res.trpc_error_code(),
            "BAD_REQUEST",
            "expected BAD_REQUEST for symlink escape, got {}",
            res.text()
        );
    }

    // 6b. Remote deployment.readLogs anchors relative logPath under /etc/dokploy/logs/ and quotes via shell_quote
    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "applicationId") VALUES ('dep-remote-rel', 'Remote Rel Log', 'done', 'demo-remote-app/build.log', $1, 'app-remote')"#,
    )
    .bind(&now_s)
    .execute(pool)
    .await
    .expect("insert dep-remote-rel");

    ssh_commands.lock().unwrap().clear();
    let res = trpc_query(
        addr,
        "deployment.readLogs",
        Some(json!({ "deploymentId": "dep-remote-rel", "tail": 25 })),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "remote readLogs failed: {}", res.text());
    let remote_cmds = ssh_commands.lock().unwrap().clone();
    assert!(
        remote_cmds
            .iter()
            .any(|c| c.contains("tail -n 25 '/etc/dokploy/logs/demo-remote-app/build.log'")),
        "expected anchored shell_quoted remote tail command, got {remote_cmds:?}"
    );

    // 7. deployment.queueList: live DeploymentQueue snapshot scoped to org (with watch gate so jobs stay active/waiting)
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let gated_queue = DeploymentQueue::new(
        Arc::new(|_| 1),
        Arc::new(move |_| {
            let mut rx = release_rx.clone();
            Box::pin(async move {
                let _ = rx.wait_for(|v| *v).await;
                Ok(())
            })
        }),
    );
    let secrets = resolve_secrets(
        |k| match k {
            "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
            _ => None,
        },
        false,
    )
    .expect("secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));
    let gated_services = Arc::new(AppServices::new(
        pool.clone(),
        cipher,
        SshPool::new(SshPoolConfig::default()),
        None,
        gated_queue.clone(),
        auth,
        BasePaths::new(base_dir.to_path_buf()),
        false,
    ));
    let gated_trpc = Arc::new(build_trpc_router(Arc::clone(&gated_services)));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gated");
    let gated_port = listener.local_addr().expect("gated addr").port();
    let gated_addr = format!("127.0.0.1:{gated_port}");
    let gated_state = AppState::new(
        gated_services,
        gated_trpc,
        None,
        "127.0.0.1".to_owned(),
        gated_port,
    );
    let gated_handle = tokio::spawn(async move {
        axum::serve(listener, build_app(gated_state)).await.expect("serve gated");
    });

    gated_queue
        .add(
            "deploy-a".to_owned(),
            dogploy_queue::DeploymentJob {
                server_id: None,
                target: dogploy_queue::DeploymentTarget::Application {
                    application_id: "app-a".to_owned(),
                },
                payload: json!({ "applicationId": "app-a" }),
            },
        )
        .await
        .expect("enqueue app-a");
    gated_queue
        .add(
            "deploy-b".to_owned(),
            dogploy_queue::DeploymentJob {
                server_id: None,
                target: dogploy_queue::DeploymentTarget::Application {
                    application_id: "app-b".to_owned(),
                },
                payload: json!({ "applicationId": "app-b" }),
            },
        )
        .await
        .expect("enqueue app-b");

    let res = trpc_query(&gated_addr, "deployment.queueList", None, owner_a_cookie).await;
    assert_eq!(res.status, 200, "queueList failed: {}", res.text());
    let q_arr = res.trpc_data().as_array().cloned().expect("queueList array");
    assert!(
        q_arr.iter().any(|j| {
            j.pointer("/data/applicationId").and_then(Value::as_str) == Some("app-a")
                && j.pointer("/servicePath/href")
                    .and_then(Value::as_str)
                    .is_some_and(|h| h.contains("/services/application/app-a"))
        }),
        "queueList must include org-a's live job with servicePath: {q_arr:?}"
    );
    assert!(
        !q_arr.iter().any(|j| {
            j.pointer("/data/applicationId").and_then(Value::as_str) == Some("app-b")
        }),
        "queueList must never leak org-b jobs to org-a: {q_arr:?}"
    );
    let _ = release_tx.send(true);
    gated_queue.close().await;
    gated_handle.abort();

    // 8. deployment.killProcess: invalid PID rejected, cross-org rejected
    let res = trpc_mutation(
        addr,
        "deployment.killProcess",
        json!({ "deploymentId": "dep-kill-bad-pid" }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    let res = trpc_mutation(
        addr,
        "deployment.killProcess",
        json!({ "deploymentId": "dep-kill-remote" }),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // 9. deployment.removeDeployment: cross-org rejected, same-org deletes
    let res = trpc_mutation(
        addr,
        "deployment.removeDeployment",
        json!({ "deploymentId": "dep-b1" }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        addr,
        "deployment.removeDeployment",
        json!({ "deploymentId": "dep-srv-a" }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200);
    let exists: Option<String> =
        sqlx::query_scalar(r#"SELECT "deploymentId" FROM "deployment" WHERE "deploymentId" = 'dep-srv-a'"#)
            .fetch_optional(pool)
            .await
            .unwrap();
    assert!(exists.is_none());

    // 10. rollback.delete & rollback.rollback: cross-org isolation, no secret leak
    let res = trpc_mutation(
        addr,
        "rollback.rollback",
        json!({ "rollbackId": "rb-a1" }),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        addr,
        "rollback.delete",
        json!({ "rollbackId": "rb-a1" }),
        owner_b_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        addr,
        "rollback.rollback",
        json!({ "rollbackId": "rb-no-ctx" }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    let res = trpc_mutation(
        addr,
        "rollback.delete",
        json!({ "rollbackId": "rb-a1" }),
        owner_a_cookie,
    )
    .await;
    assert_eq!(res.status, 200, "rollback.delete failed: {}", res.text());
    let rb_out = res.trpc_data();
    assert!(
        rb_out.get("fullContext").is_none(),
        "rollback.delete must not leak fullContext"
    );
    let exists: Option<String> =
        sqlx::query_scalar(r#"SELECT "rollbackId" FROM "rollback" WHERE "rollbackId" = 'rb-a1'"#)
            .fetch_optional(pool)
            .await
            .unwrap();
    assert!(exists.is_none());
}

#[derive(Clone)]
struct RecordingTraefikSsh {
    authorized_key: PublicKey,
    commands: Arc<Mutex<Vec<String>>>,
    stdins: Arc<Mutex<Vec<String>>>,
    last_stdin: Arc<Mutex<Vec<u8>>>,
}

impl server::Server for RecordingTraefikSsh {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for RecordingTraefikSsh {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == "root" && key.public_key.key_data() == self.authorized_key.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        let expects_stdin = cmd.contains("cat >") || cmd.contains("cat>");
        self.commands.lock().unwrap().push(cmd);
        self.last_stdin.lock().unwrap().clear();
        session.channel_success(channel)?;
        if !expects_stdin {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.last_stdin.lock().unwrap().extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let buf = self.last_stdin.lock().unwrap().clone();
        if !buf.is_empty() {
            self.stdins
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());
        }
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn start_recording_ssh_server() -> (u16, String, Arc<Mutex<Vec<String>>>, Arc<Mutex<Vec<String>>>) {
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let client_key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("client key");
    let client_pem = client_key.to_openssh(ssh_key::LineEnding::LF).expect("pem").to_string();
    let authorized_key = client_key.public_key().clone();
    let host_key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("host key");

    let commands = Arc::new(Mutex::new(Vec::new()));
    let stdins = Arc::new(Mutex::new(Vec::new()));
    let handler = RecordingTraefikSsh {
        authorized_key,
        commands: Arc::clone(&commands),
        stdins: Arc::clone(&stdins),
        last_stdin: Arc::new(Mutex::new(Vec::new())),
    };

    let mut cfg = server::Config::default();
    cfg.keys.push(host_key);
    cfg.methods = MethodSet::from([russh::MethodKind::PublicKey].as_slice());
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let port = listener.local_addr().expect("ssh addr").port();
    tokio::spawn(async move {
        let mut srv = handler;
        let _ = srv.run_on_socket(cfg, &listener).await;
    });

    (port, client_pem, commands, stdins)
}

#[tokio::test]
async fn test_api_workloads_a_against_postgres16() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping test_api_workloads_a_against_postgres16: TEST_DATABASE_URL not set");
        return;
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base_dir = std::env::temp_dir().join(format!("dogploy-wl-a-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&base_dir).expect("create temp base dir");

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let res = tokio::spawn(run_all_tests(pool.clone(), base_dir.clone())).await;
    teardown_temp_db(&admin_url, &db_name, pool).await;
    let _ = std::fs::remove_dir_all(&base_dir);
    res.expect("api_workloads_a test body panicked");
}
