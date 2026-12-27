use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{Duration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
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

    handle.abort();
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
