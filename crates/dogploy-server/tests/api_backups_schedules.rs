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
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "api-backups-schedules-test-secret-do-not-use-0123456789abcdef";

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
    let db_name = format!("dogploy_api_bak_{}_{}", std::process::id(), nanos);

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
    .expect("resolve secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));
    let paths = BasePaths::new(std::env::temp_dir().join("dogploy-test-backups"));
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

struct TrpcResp {
    status: u16,
    raw_body: String,
    json: Value,
}

async fn raw_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> TrpcResp {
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
    stream.write_all(req.as_bytes()).await.expect("write req");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
    }
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");
    let text = String::from_utf8_lossy(&buf);
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let json = serde_json::from_str(body_part).unwrap_or(Value::Null);
    TrpcResp {
        status,
        raw_body: body_part.to_owned(),
        json,
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn trpc_query(
    addr: std::net::SocketAddr,
    proc_name: &str,
    input: Value,
    cookie: &str,
) -> TrpcResp {
    let wrapped = json!({ "json": input }).to_string();
    let path = format!("/api/trpc/{proc_name}?input={}", urlencode(&wrapped));
    raw_http(addr, "GET", &path, Some(cookie), None).await
}

async fn trpc_mutation(
    addr: std::net::SocketAddr,
    proc_name: &str,
    input: Value,
    cookie: &str,
) -> TrpcResp {
    let wrapped = json!({ "json": input }).to_string();
    let path = format!("/api/trpc/{proc_name}");
    raw_http(addr, "POST", &path, Some(cookie), Some(&wrapped)).await
}

fn ok_data(resp: &TrpcResp) -> &Value {
    assert_eq!(
        resp.status, 200,
        "expected 200, got {}: {}",
        resp.status, resp.raw_body
    );
    &resp.json["result"]["data"]["json"]
}

fn err_code(resp: &TrpcResp) -> &str {
    resp.json["error"]["json"]["data"]["code"]
        .as_str()
        .unwrap_or("")
}

async fn seed_user(services: &AppServices, user_id: &str, email: &str) {
    let now = Utc::now();
    let pw_hash = hash_password("TestPassword123!").expect("hash");

    sqlx::query(
        r#"
        INSERT INTO "user" ("id", "firstName", "lastName", "email", "email_verified", "createdAt", "created_at", "updated_at")
        VALUES ($1, 'Test', 'User', $2, true, $3, $4, $4)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(email)
    .bind(now.to_rfc3339())
    .bind(now.naive_utc())
    .execute(&services.pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"
        INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
        VALUES ($1, $2, 'credential', $2, $3, $4, $4)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(format!("acc-{user_id}"))
    .bind(user_id)
    .bind(&pw_hash)
    .bind(now.naive_utc())
    .execute(&services.pool)
    .await
    .expect("insert account");
}

async fn seed_org(
    services: &AppServices,
    org_id: &str,
    name: &str,
    owner_id: &str,
    require_sensitive: bool,
) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "owner_id", "created_at", "require_sensitive_action_verification")
        VALUES ($1, $2, $1, $3, $4, $5)
        ON CONFLICT ("id") DO UPDATE
        SET "require_sensitive_action_verification" = EXCLUDED."require_sensitive_action_verification"
        "#,
    )
    .bind(org_id)
    .bind(name)
    .bind(owner_id)
    .bind(now)
    .bind(require_sensitive)
    .execute(&services.pool)
    .await
    .expect("insert org");
}

async fn seed_user_and_session(
    services: &AppServices,
    user_id: &str,
    email: &str,
    org_id: &str,
    role: &str,
    session_age_secs: i64,
    sensitive_verified: bool,
) -> String {
    let now = Utc::now();
    seed_user(services, user_id, email).await;

    sqlx::query(
        r#"
        INSERT INTO "member" (
            "id", "organization_id", "user_id", "role", "created_at",
            "canCreateProjects", "canAccessToSSHKeys", "canCreateServices",
            "canDeleteServices", "canDeleteProjects", "canAccessToDocker",
            "canAccessToAPI", "canAccessToGitProviders", "canAccessToTraefikFiles",
            "canDeleteEnvironments", "canCreateEnvironments"
        )
        VALUES ($1, $2, $3, $4, $5, true, true, true, true, true, true, true, true, true, true, true)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(format!("mem-{user_id}-{org_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .bind(now.naive_utc())
    .execute(&services.pool)
    .await
    .expect("insert member");

    let session_id = format!("sess-{user_id}-{org_id}");
    let token = format!("tok-{user_id}-{org_id}");
    let created_at = (now - Duration::seconds(session_age_secs)).naive_utc();
    let expires_at = (now + Duration::hours(24)).naive_utc();
    let verified_at = sensitive_verified.then(|| now.naive_utc());

    sqlx::query(
        r#"
        INSERT INTO "session" (
            "id", "expires_at", "token", "created_at", "updated_at",
            "user_id", "active_organization_id", "sensitive_verified_at"
        )
        VALUES ($1, $2, $3, $4, $4, $5, $6, $7)
        "#,
    )
    .bind(&session_id)
    .bind(expires_at)
    .bind(&token)
    .bind(created_at)
    .bind(user_id)
    .bind(org_id)
    .bind(verified_at)
    .execute(&services.pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(&token, TEST_SECRET);
    format!("{SESSION_COOKIE_NAME}={signed}")
}

fn assert_no_secrets_leaked(resp: &TrpcResp, secrets: &[&str]) {
    assert!(
        !resp.raw_body.contains("enc:v1:"),
        "response must never leak ciphertext: {}",
        resp.raw_body
    );
    for secret in secrets {
        assert!(
            !resp.raw_body.contains(secret),
            "response must never leak secret {secret}: {}",
            resp.raw_body
        );
    }
}

#[tokio::test]
async fn destination_encryption_zero_leaks_ssrf_rbac_and_isolation() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping destination integration test: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    seed_user(&server.services, "user-owner-a", "owner-a@example.com").await;
    seed_user(&server.services, "user-owner-b", "owner-b@example.com").await;
    seed_org(&server.services, "org-a", "Org A", "user-owner-a", true).await;
    seed_org(&server.services, "org-b", "Org B", "user-owner-b", false).await;

    let owner_a = seed_user_and_session(
        &server.services,
        "user-owner-a",
        "owner-a@example.com",
        "org-a",
        "owner",
        0,
        true,
    )
    .await;
    let member_a = seed_user_and_session(
        &server.services,
        "user-member-a",
        "member-a@example.com",
        "org-a",
        "member",
        0,
        true,
    )
    .await;
    let owner_a_stale = seed_user_and_session(
        &server.services,
        "user-owner-a-stale",
        "owner-a-stale@example.com",
        "org-a",
        "owner",
        600, // older than 5m sensitive verification window
        false,
    )
    .await;
    let owner_b = seed_user_and_session(
        &server.services,
        "user-owner-b",
        "owner-b@example.com",
        "org-b",
        "owner",
        0,
        true,
    )
    .await;

    let access_key = "AKIA_TEST_ACCESS_KEY_01";
    let secret_key = "SUPER_SECRET_ACCESS_KEY_01";
    let enc_key = "my-backup-encryption-key-2026!";

    // 1. Create destination in Org A with encryption enabled.
    let create_resp = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "Primary MinIO",
            "provider": "Minio",
            "accessKey": access_key,
            "secretAccessKey": secret_key,
            "bucket": "app-backups",
            "region": "us-east-1",
            "endpoint": "http://10.0.0.15:9000",
            "additionalFlags": ["--s3-chunk-size=64M"],
            "encryptionEnabled": true,
            "encryptionKey": enc_key
        }),
        &owner_a,
    )
    .await;
    let created = ok_data(&create_resp);
    let dest_a_id = created["destinationId"].as_str().unwrap().to_owned();
    assert_no_secrets_leaked(&create_resp, &[access_key, secret_key, enc_key]);
    assert!(created.get("accessKey").is_none());
    assert!(created.get("secretAccessKey").is_none());
    assert!(created.get("encryptionKey").is_none());

    // Verify encrypted at rest in Postgres (`enc:v1:`).
    let row = sqlx::query(
        r#"SELECT "accessKey", "secretAccessKey", "encryptionKey" FROM "destination" WHERE "destinationId" = $1"#,
    )
    .bind(&dest_a_id)
    .fetch_one(&pool)
    .await
    .expect("fetch destination row");
    let db_access: String = row.get("accessKey");
    let db_secret: String = row.get("secretAccessKey");
    let db_enc_key: String = row.get("encryptionKey");
    assert!(db_access.starts_with("enc:v1:"), "accessKey must be encrypted: {db_access}");
    assert!(db_secret.starts_with("enc:v1:"), "secretAccessKey must be encrypted: {db_secret}");
    assert!(db_enc_key.starts_with("enc:v1:"), "encryptionKey must be encrypted: {db_enc_key}");
    assert!(!db_access.contains(access_key));
    assert!(!db_secret.contains(secret_key));
    assert!(!db_enc_key.contains(enc_key));

    // Create destination in Org B to verify org isolation.
    let create_b = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "Org B R2",
            "provider": "Cloudflare",
            "accessKey": "AKIA_ORG_B_KEY",
            "secretAccessKey": "SECRET_ORG_B_KEY",
            "bucket": "org-b-backups",
            "region": "auto",
            "endpoint": "http://100.64.0.10:9000",
            "encryptionEnabled": false
        }),
        &owner_b,
    )
    .await;
    let dest_b_id = ok_data(&create_b)["destinationId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Verify `one` and `all` never leak secrets or ciphertext.
    let one_resp = trpc_query(
        server.addr,
        "destination.one",
        json!({ "destinationId": dest_a_id }),
        &owner_a,
    )
    .await;
    let one_data = ok_data(&one_resp);
    assert_eq!(one_data["name"], "Primary MinIO");
    assert_no_secrets_leaked(&one_resp, &[access_key, secret_key, enc_key]);

    let all_resp = trpc_query(server.addr, "destination.all", json!({}), &owner_a).await;
    let all_arr = ok_data(&all_resp).as_array().unwrap();
    assert_eq!(all_arr.len(), 1);
    assert_eq!(all_arr[0]["destinationId"], dest_a_id);
    assert_no_secrets_leaked(&all_resp, &[access_key, secret_key, enc_key]);

    // 3. Verify `update` preserves omitted secrets, replaces provided secrets, and never leaks.
    let new_secret_key = "ROTATED_SECRET_KEY_02";
    let update_resp = trpc_mutation(
        server.addr,
        "destination.update",
        json!({
            "destinationId": dest_a_id,
            "name": "Primary MinIO Renamed",
            "secretAccessKey": new_secret_key
        }),
        &owner_a,
    )
    .await;
    let updated = ok_data(&update_resp);
    assert_eq!(updated["name"], "Primary MinIO Renamed");
    assert_no_secrets_leaked(
        &update_resp,
        &[access_key, secret_key, new_secret_key, enc_key],
    );

    let row_after = sqlx::query(
        r#"SELECT "accessKey", "secretAccessKey", "encryptionKey" FROM "destination" WHERE "destinationId" = $1"#,
    )
    .bind(&dest_a_id)
    .fetch_one(&pool)
    .await
    .expect("fetch destination row after update");
    assert_eq!(
        row_after.get::<String, _>("accessKey"),
        db_access,
        "omitted accessKey must be preserved"
    );
    assert_eq!(
        row_after.get::<String, _>("encryptionKey"),
        db_enc_key,
        "omitted encryptionKey must be preserved"
    );
    let db_secret_after: String = row_after.get("secretAccessKey");
    assert!(db_secret_after.starts_with("enc:v1:"));
    assert_ne!(db_secret_after, db_secret);
    assert!(!db_secret_after.contains(new_secret_key));

    // Double-option clear: setting encryptionEnabled=false and encryptionKey=null clears it.
    let clear_resp = trpc_mutation(
        server.addr,
        "destination.update",
        json!({
            "destinationId": dest_a_id,
            "encryptionEnabled": false,
            "encryptionKey": null
        }),
        &owner_a,
    )
    .await;
    let _ = ok_data(&clear_resp);
    let cleared_key: Option<String> = sqlx::query_scalar(
        r#"SELECT "encryptionKey" FROM "destination" WHERE "destinationId" = $1"#,
    )
    .bind(&dest_a_id)
    .fetch_one(&pool)
    .await
    .expect("fetch cleared encryptionKey");
    assert!(cleared_key.is_none(), "null encryptionKey must clear column");

    // 4. SSRF rejection on create, update, and testConnection.
    for blocked_endpoint in [
        "http://169.254.169.254/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://2852039166/",
    ] {
        let r_create = trpc_mutation(
            server.addr,
            "destination.create",
            json!({
                "name": "SSRF Test",
                "provider": "Other",
                "accessKey": "AKIA_TEST",
                "secretAccessKey": "SECRET_TEST",
                "bucket": "test-bucket",
                "region": "us-east-1",
                "endpoint": blocked_endpoint
            }),
            &owner_a,
        )
        .await;
        assert_eq!(
            err_code(&r_create),
            "BAD_REQUEST",
            "create should block {blocked_endpoint}: {}",
            r_create.raw_body
        );

        let r_update = trpc_mutation(
            server.addr,
            "destination.update",
            json!({
                "destinationId": dest_a_id,
                "endpoint": blocked_endpoint
            }),
            &owner_a,
        )
        .await;
        assert_eq!(
            err_code(&r_update),
            "BAD_REQUEST",
            "update should block {blocked_endpoint}: {}",
            r_update.raw_body
        );

        let r_test = trpc_mutation(
            server.addr,
            "destination.testConnection",
            json!({
                "provider": "Other",
                "accessKey": "AKIA_TEST",
                "secretAccessKey": "SECRET_TEST",
                "bucket": "test-bucket",
                "region": "us-east-1",
                "endpoint": blocked_endpoint
            }),
            &owner_a,
        )
        .await;
        assert_eq!(
            err_code(&r_test),
            "BAD_REQUEST",
            "testConnection should block {blocked_endpoint}: {}",
            r_test.raw_body
        );
    }

    // Disallowed flags and control chars rejected.
    for bad_flag in ["--config=/etc/passwd", "--s3-env-auth=true", "--s3-region=us;id"] {
        let r = trpc_mutation(
            server.addr,
            "destination.create",
            json!({
                "name": "Bad Flag",
                "accessKey": "AKIA",
                "secretAccessKey": "SECRET",
                "bucket": "bkt",
                "region": "us-east-1",
                "endpoint": "",
                "additionalFlags": [bad_flag]
            }),
            &owner_a,
        )
        .await;
        assert_eq!(err_code(&r), "BAD_REQUEST", "flag {bad_flag} must be rejected");
    }

    let r_ctrl = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "Bad\nName",
            "accessKey": "AKIA",
            "secretAccessKey": "SECRET",
            "bucket": "bkt",
            "region": "us-east-1",
            "endpoint": ""
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&r_ctrl), "BAD_REQUEST");

    // 5. Cross-org NOT_FOUND on one, update, remove, testConnection.
    let x_one = trpc_query(
        server.addr,
        "destination.one",
        json!({ "destinationId": dest_b_id }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_one), "NOT_FOUND");

    let x_update = trpc_mutation(
        server.addr,
        "destination.update",
        json!({ "destinationId": dest_b_id, "name": "Hijack" }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_update), "NOT_FOUND");

    let x_remove = trpc_mutation(
        server.addr,
        "destination.remove",
        json!({ "destinationId": dest_b_id }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_remove), "NOT_FOUND");

    let x_test = trpc_mutation(
        server.addr,
        "destination.testConnection",
        json!({ "destinationId": dest_b_id }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_test), "NOT_FOUND");

    // 6. Member RBAC denial on destination.*, allowed on backupOptions/volumeBackupOptions.
    let m_all = trpc_query(server.addr, "destination.all", json!({}), &member_a).await;
    assert_eq!(err_code(&m_all), "FORBIDDEN");

    let m_one = trpc_query(
        server.addr,
        "destination.one",
        json!({ "destinationId": dest_a_id }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_one), "FORBIDDEN");

    let m_create = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "Member Attempt",
            "accessKey": "AKIA",
            "secretAccessKey": "SECRET",
            "bucket": "bkt",
            "region": "us-east-1",
            "endpoint": ""
        }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_create), "FORBIDDEN");

    let m_update = trpc_mutation(
        server.addr,
        "destination.update",
        json!({ "destinationId": dest_a_id, "name": "Member Edit" }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_update), "FORBIDDEN");

    let m_remove = trpc_mutation(
        server.addr,
        "destination.remove",
        json!({ "destinationId": dest_a_id }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_remove), "FORBIDDEN");

    let m_test = trpc_mutation(
        server.addr,
        "destination.testConnection",
        json!({ "destinationId": dest_a_id }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_test), "FORBIDDEN");

    let bak_opts = trpc_query(
        server.addr,
        "destination.backupOptions",
        json!({}),
        &member_a,
    )
    .await;
    let bak_arr = ok_data(&bak_opts).as_array().unwrap();
    assert_eq!(bak_arr.len(), 1);
    assert_eq!(bak_arr[0]["destinationId"], dest_a_id);
    assert_eq!(bak_arr[0]["name"], "Primary MinIO Renamed");
    assert_no_secrets_leaked(&bak_opts, &[access_key, secret_key, new_secret_key, enc_key]);

    let vol_opts = trpc_query(
        server.addr,
        "destination.volumeBackupOptions",
        json!({}),
        &member_a,
    )
    .await;
    let vol_arr = ok_data(&vol_opts).as_array().unwrap();
    assert_eq!(vol_arr.len(), 1);
    assert_eq!(vol_arr[0]["destinationId"], dest_a_id);

    // 7. Sensitive verification enforced on remove when stale.
    let stale_remove = trpc_mutation(
        server.addr,
        "destination.remove",
        json!({ "destinationId": dest_a_id }),
        &owner_a_stale,
    )
    .await;
    assert_eq!(err_code(&stale_remove), "FORBIDDEN");
    assert!(
        stale_remove.raw_body.contains("SENSITIVE_VERIFICATION_REQUIRED"),
        "expected SENSITIVE_VERIFICATION_REQUIRED, got: {}",
        stale_remove.raw_body
    );

    // Verified owner can remove.
    let remove_resp = trpc_mutation(
        server.addr,
        "destination.remove",
        json!({ "destinationId": dest_a_id }),
        &owner_a,
    )
    .await;
    let removed = ok_data(&remove_resp);
    assert_eq!(removed["destinationId"], dest_a_id);
    assert_no_secrets_leaked(
        &remove_resp,
        &[access_key, secret_key, new_secret_key, enc_key],
    );

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

async fn seed_project_env_pg_compose(
    services: &AppServices,
    org_id: &str,
    prefix: &str,
) -> (String, String, String, String) {
    let project_id = format!("{prefix}-proj");
    let env_id = format!("{prefix}-env");
    let pg_id = format!("{prefix}-pg");
    let compose_id = format!("{prefix}-cmp");
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "project" ("projectId", "name", "organizationId", "createdAt")
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(&project_id)
    .bind(format!("{prefix} Project"))
    .bind(org_id)
    .bind(&now)
    .execute(&services.pool)
    .await
    .expect("insert project");

    sqlx::query(
        r#"
        INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt")
        VALUES ($1, 'production', $2, $3)
        "#,
    )
    .bind(&env_id)
    .bind(&project_id)
    .bind(&now)
    .execute(&services.pool)
    .await
    .expect("insert environment");

    sqlx::query(
        r#"
        INSERT INTO "postgres" (
            "postgresId", "name", "appName", "databaseName", "databaseUser",
            "databasePassword", "dockerImage", "environmentId", "createdAt"
        )
        VALUES ($1, $2, $3, 'appdb', 'pguser', 'SecretPass123', 'postgres:16', $4, $5)
        "#,
    )
    .bind(&pg_id)
    .bind(format!("{prefix} Postgres"))
    .bind(format!("{prefix}-pg-app"))
    .bind(&env_id)
    .bind(&now)
    .execute(&services.pool)
    .await
    .expect("insert postgres");

    sqlx::query(
        r#"
        INSERT INTO "compose" (
            "composeId", "name", "appName", "environmentId", "createdAt"
        )
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(&compose_id)
    .bind(format!("{prefix} Compose"))
    .bind(format!("{prefix}-cmp-app"))
    .bind(&env_id)
    .bind(&now)
    .execute(&services.pool)
    .await
    .expect("insert compose");

    (project_id, env_id, pg_id, compose_id)
}

#[tokio::test]
async fn backup_crud_isolation_traversal_sensitive_and_rbac() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping backup integration test: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    seed_user(&server.services, "bak-owner-a", "bak-owner-a@example.com").await;
    seed_user(&server.services, "bak-owner-b", "bak-owner-b@example.com").await;
    seed_org(&server.services, "bak-org-a", "Backup Org A", "bak-owner-a", true).await;
    seed_org(&server.services, "bak-org-b", "Backup Org B", "bak-owner-b", false).await;

    let owner_a = seed_user_and_session(
        &server.services,
        "bak-owner-a",
        "bak-owner-a@example.com",
        "bak-org-a",
        "owner",
        0,
        true,
    )
    .await;
    let owner_a_stale = seed_user_and_session(
        &server.services,
        "bak-owner-a-stale",
        "bak-owner-a-stale@example.com",
        "bak-org-a",
        "owner",
        600,
        false,
    )
    .await;
    let member_a = seed_user_and_session(
        &server.services,
        "bak-member-a",
        "bak-member-a@example.com",
        "bak-org-a",
        "member",
        0,
        true,
    )
    .await;
    let owner_b = seed_user_and_session(
        &server.services,
        "bak-owner-b",
        "bak-owner-b@example.com",
        "bak-org-b",
        "owner",
        0,
        true,
    )
    .await;

    let (_, _, pg_a_id, compose_a_id) =
        seed_project_env_pg_compose(&server.services, "bak-org-a", "org-a").await;
    let (_, _, pg_b_id, _) =
        seed_project_env_pg_compose(&server.services, "bak-org-b", "org-b").await;

    let dest_a_resp = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "Org A Dest",
            "provider": "Minio",
            "accessKey": "AKIA_BAK_A",
            "secretAccessKey": "SECRET_BAK_A",
            "bucket": "bak-a-bucket",
            "region": "us-east-1",
            "endpoint": "http://10.0.0.21:9000"
        }),
        &owner_a,
    )
    .await;
    let dest_a_id = ok_data(&dest_a_resp)["destinationId"]
        .as_str()
        .unwrap()
        .to_owned();

    let dest_b_resp = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "Org B Dest",
            "provider": "Minio",
            "accessKey": "AKIA_BAK_B",
            "secretAccessKey": "SECRET_BAK_B",
            "bucket": "bak-b-bucket",
            "region": "us-east-1",
            "endpoint": "http://10.0.0.22:9000"
        }),
        &owner_b,
    )
    .await;
    let dest_b_id = ok_data(&dest_b_resp)["destinationId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. CRUD for Postgres DB backup (also verify server forces userId = session.user_id)
    let create_pg = trpc_mutation(
        server.addr,
        "backup.create",
        json!({
            "schedule": "0 2 * * *",
            "enabled": true,
            "prefix": "db/pg",
            "customName": "nightly-pg",
            "destinationId": dest_a_id,
            "keepLatestCount": 7,
            "database": "appdb",
            "databaseType": "postgres",
            "backupType": "database",
            "postgresId": pg_a_id,
            "userId": "spoofed-other-user-id"
        }),
        &owner_a,
    )
    .await;
    let create_pg_data = ok_data(&create_pg);
    assert_eq!(
        create_pg_data["userId"], "bak-owner-a",
        "backup.create must force session userId"
    );
    let pg_bak_id = create_pg_data["backupId"].as_str().unwrap().to_owned();
    assert_no_secrets_leaked(&create_pg, &["AKIA_BAK_A", "SECRET_BAK_A"]);

    // Reject multiple parent IDs on backup.create
    let multi_parent = trpc_mutation(
        server.addr,
        "backup.create",
        json!({
            "schedule": "0 2 * * *",
            "prefix": "db/pg",
            "destinationId": dest_a_id,
            "database": "appdb",
            "databaseType": "postgres",
            "backupType": "database",
            "postgresId": pg_a_id,
            "composeId": compose_a_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&multi_parent), "BAD_REQUEST");

    let one_pg = trpc_query(
        server.addr,
        "backup.one",
        json!({ "backupId": pg_bak_id }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&one_pg)["prefix"], "db/pg");
    assert_eq!(ok_data(&one_pg)["keepLatestCount"], 7);
    assert_no_secrets_leaked(&one_pg, &["AKIA_BAK_A", "SECRET_BAK_A"]);

    let upd_pg = trpc_mutation(
        server.addr,
        "backup.update",
        json!({
            "backupId": pg_bak_id,
            "schedule": "0 4 * * *",
            "enabled": false,
            "prefix": "db/pg-v2",
            "destinationId": dest_a_id,
            "database": "appdb",
            "databaseType": "postgres",
            "keepLatestCount": 14,
            "customName": "daily-pg"
        }),
        &owner_a,
    )
    .await;
    let upd_data = ok_data(&upd_pg);
    assert_eq!(upd_data["schedule"], "0 4 * * *");
    assert_eq!(upd_data["prefix"], "db/pg-v2");
    assert_eq!(upd_data["keepLatestCount"], 14);
    assert_eq!(upd_data["enabled"], false);

    // 2. CRUD for Compose backup
    let create_cmp = trpc_mutation(
        server.addr,
        "backup.create",
        json!({
            "schedule": "@daily",
            "enabled": true,
            "prefix": "compose/app",
            "destinationId": dest_a_id,
            "database": "appdb",
            "databaseType": "postgres",
            "backupType": "compose",
            "composeId": compose_a_id,
            "serviceName": "db",
            "metadata": { "postgres": { "databaseUser": "postgres" } }
        }),
        &owner_a,
    )
    .await;
    let cmp_bak_id = ok_data(&create_cmp)["backupId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Cross-org NOT_FOUND checks
    let x_create_dest = trpc_mutation(
        server.addr,
        "backup.create",
        json!({
            "schedule": "0 2 * * *",
            "prefix": "db/pg",
            "destinationId": dest_b_id,
            "database": "appdb",
            "databaseType": "postgres",
            "backupType": "database",
            "postgresId": pg_a_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_create_dest), "NOT_FOUND");

    let x_create_pg = trpc_mutation(
        server.addr,
        "backup.create",
        json!({
            "schedule": "0 2 * * *",
            "prefix": "db/pg",
            "destinationId": dest_a_id,
            "database": "appdb",
            "databaseType": "postgres",
            "backupType": "database",
            "postgresId": pg_b_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_create_pg), "NOT_FOUND");

    let x_one = trpc_query(
        server.addr,
        "backup.one",
        json!({ "backupId": pg_bak_id }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_one), "NOT_FOUND");

    let x_update = trpc_mutation(
        server.addr,
        "backup.update",
        json!({
            "backupId": pg_bak_id,
            "schedule": "0 2 * * *",
            "prefix": "db/pg",
            "destinationId": dest_b_id,
            "database": "appdb",
            "databaseType": "postgres"
        }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_update), "NOT_FOUND");

    let x_remove = trpc_mutation(
        server.addr,
        "backup.remove",
        json!({ "backupId": pg_bak_id }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_remove), "NOT_FOUND");

    let x_list = trpc_query(
        server.addr,
        "backup.listBackupFilesByBackupId",
        json!({ "backupId": pg_bak_id }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_list), "NOT_FOUND");

    let x_dl = trpc_mutation(
        server.addr,
        "backup.getDownloadUrl",
        json!({ "backupId": pg_bak_id, "fileName": "dump.sql.gz" }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_dl), "NOT_FOUND");

    // 4. Path traversal & injection rejection
    for bad in ["../etc/passwd", "foo/../../bar", "a\0b", "a\r\nb"] {
        let r_prefix = trpc_mutation(
            server.addr,
            "backup.create",
            json!({
                "schedule": "0 2 * * *",
                "prefix": bad,
                "destinationId": dest_a_id,
                "database": "appdb",
                "databaseType": "postgres",
                "backupType": "database",
                "postgresId": pg_a_id
            }),
            &owner_a,
        )
        .await;
        assert_eq!(
            err_code(&r_prefix),
            "BAD_REQUEST",
            "bad prefix {bad:?} must be rejected"
        );

        let r_custom = trpc_mutation(
            server.addr,
            "backup.create",
            json!({
                "schedule": "0 2 * * *",
                "prefix": "db/pg",
                "customName": bad,
                "destinationId": dest_a_id,
                "database": "appdb",
                "databaseType": "postgres",
                "backupType": "database",
                "postgresId": pg_a_id
            }),
            &owner_a,
        )
        .await;
        assert_eq!(
            err_code(&r_custom),
            "BAD_REQUEST",
            "bad customName {bad:?} must be rejected"
        );

        let r_restore = trpc_mutation(
            server.addr,
            "backup.restoreBackupWithLogs",
            json!({
                "databaseId": pg_a_id,
                "databaseType": "postgres",
                "backupType": "database",
                "databaseName": "appdb",
                "backupFile": bad,
                "destinationId": dest_a_id
            }),
            &owner_a,
        )
        .await;
        assert_eq!(
            err_code(&r_restore),
            "BAD_REQUEST",
            "bad backupFile {bad:?} must be rejected"
        );
    }

    // 5. Web-server backup requires owner/admin
    let create_ws = trpc_mutation(
        server.addr,
        "backup.create",
        json!({
            "schedule": "0 3 * * *",
            "enabled": false,
            "prefix": "webserver",
            "destinationId": dest_a_id,
            "database": "webserver",
            "databaseType": "web-server",
            "backupType": "database"
        }),
        &owner_a,
    )
    .await;
    let ws_bak_id = ok_data(&create_ws)["backupId"]
        .as_str()
        .unwrap()
        .to_owned();

    let m_ws = trpc_mutation(
        server.addr,
        "backup.manualBackupWebServer",
        json!({ "backupId": ws_bak_id }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_ws), "FORBIDDEN");

    // 6. Sensitive verification enforced on remove
    let stale_remove = trpc_mutation(
        server.addr,
        "backup.remove",
        json!({ "backupId": pg_bak_id }),
        &owner_a_stale,
    )
    .await;
    assert_eq!(err_code(&stale_remove), "FORBIDDEN");
    assert!(
        stale_remove
            .raw_body
            .contains("SENSITIVE_VERIFICATION_REQUIRED"),
        "expected SENSITIVE_VERIFICATION_REQUIRED, got: {}",
        stale_remove.raw_body
    );

    // Verified owner removes all created backups
    for id in [&pg_bak_id, &cmp_bak_id, &ws_bak_id] {
        let rm = trpc_mutation(
            server.addr,
            "backup.remove",
            json!({ "backupId": id }),
            &owner_a,
        )
        .await;
        assert_eq!(ok_data(&rm)["backupId"], id.as_str());
    }

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn schedule_crud_isolation_validation_sensitive_and_rbac() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping schedule integration test: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    seed_user(&server.services, "sch-owner-a", "sch-owner-a@example.com").await;
    seed_user(&server.services, "sch-owner-b", "sch-owner-b@example.com").await;
    seed_org(&server.services, "sch-org-a", "Schedule Org A", "sch-owner-a", true).await;
    seed_org(&server.services, "sch-org-b", "Schedule Org B", "sch-owner-b", false).await;

    let owner_a = seed_user_and_session(
        &server.services,
        "sch-owner-a",
        "sch-owner-a@example.com",
        "sch-org-a",
        "owner",
        0,
        true,
    )
    .await;
    let owner_a_stale = seed_user_and_session(
        &server.services,
        "sch-owner-a-stale",
        "sch-owner-a-stale@example.com",
        "sch-org-a",
        "owner",
        600,
        false,
    )
    .await;
    let member_a = seed_user_and_session(
        &server.services,
        "sch-member-a",
        "sch-member-a@example.com",
        "sch-org-a",
        "member",
        0,
        true,
    )
    .await;
    let owner_b = seed_user_and_session(
        &server.services,
        "sch-owner-b",
        "sch-owner-b@example.com",
        "sch-org-b",
        "owner",
        0,
        true,
    )
    .await;

    let (_proj_a, _env_a, pg_a_id, _cmp_a_id) =
        seed_project_env_pg_compose(&server.services, "sch-org-a", "scha").await;
    let (_proj_b, _env_b, pg_b_id, _cmp_b_id) =
        seed_project_env_pg_compose(&server.services, "sch-org-b", "schb").await;

    // 1. Create schedule for Org A postgres
    let create_a = trpc_mutation(
        server.addr,
        "schedule.create",
        json!({
            "name": "Nightly Vacuum",
            "cronExpression": "0 3 * * *",
            "scheduleType": "postgres",
            "postgresId": pg_a_id,
            "command": "echo vacuum",
            "script": "echo ok",
            "enabled": true,
            "timezone": "UTC"
        }),
        &owner_a,
    )
    .await;
    let created_a = ok_data(&create_a);
    let sch_a_id = created_a["scheduleId"].as_str().unwrap().to_owned();
    assert_eq!(created_a["shellType"], "sh");
    assert_eq!(created_a["scheduleType"], "postgres");

    // 2. List & One
    let list_resp = trpc_query(
        server.addr,
        "schedule.list",
        json!({ "id": pg_a_id, "scheduleType": "postgres" }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&list_resp).as_array().unwrap().len(), 1);

    let one_resp = trpc_query(
        server.addr,
        "schedule.one",
        json!({ "scheduleId": sch_a_id }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&one_resp)["name"], "Nightly Vacuum");

    // 3. Update (valid + retargeting rejection)
    let upd_resp = trpc_mutation(
        server.addr,
        "schedule.update",
        json!({
            "scheduleId": sch_a_id,
            "name": "Hourly Check",
            "cronExpression": "0 * * * *",
            "enabled": false
        }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&upd_resp)["name"], "Hourly Check");
    assert_eq!(ok_data(&upd_resp)["enabled"], false);

    let retarget = trpc_mutation(
        server.addr,
        "schedule.update",
        json!({
            "scheduleId": sch_a_id,
            "scheduleType": "application"
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&retarget), "BAD_REQUEST");

    // 4. Invalid cron and timezone rejection
    let bad_cron = trpc_mutation(
        server.addr,
        "schedule.create",
        json!({
            "name": "Bad Cron",
            "cronExpression": "99 * * * *",
            "scheduleType": "postgres",
            "postgresId": pg_a_id,
            "command": "echo hi"
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&bad_cron), "BAD_REQUEST");

    let bad_tz = trpc_mutation(
        server.addr,
        "schedule.create",
        json!({
            "name": "Bad TZ",
            "cronExpression": "0 * * * *",
            "scheduleType": "postgres",
            "postgresId": pg_a_id,
            "command": "echo hi",
            "timezone": "UTC; rm -rf /"
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&bad_tz), "BAD_REQUEST");

    // 5. Cross-org NOT_FOUND
    let x_one = trpc_query(
        server.addr,
        "schedule.one",
        json!({ "scheduleId": sch_a_id }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_one), "NOT_FOUND");

    let x_create = trpc_mutation(
        server.addr,
        "schedule.create",
        json!({
            "name": "Cross Org",
            "cronExpression": "0 0 * * *",
            "scheduleType": "postgres",
            "postgresId": pg_b_id,
            "command": "echo nope"
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_create), "NOT_FOUND");

    let x_delete = trpc_mutation(
        server.addr,
        "schedule.delete",
        json!({ "scheduleId": sch_a_id }),
        &owner_b,
    )
    .await;
    assert_eq!(err_code(&x_delete), "NOT_FOUND");

    // 6. dokploy-server host schedule: member FORBIDDEN, owner allowed
    let m_host = trpc_mutation(
        server.addr,
        "schedule.create",
        json!({
            "name": "Host Cleanup",
            "cronExpression": "@daily",
            "scheduleType": "dokploy-server",
            "command": "echo cleanup"
        }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_host), "FORBIDDEN");

    let o_host = trpc_mutation(
        server.addr,
        "schedule.create",
        json!({
            "name": "Host Cleanup",
            "cronExpression": "@daily",
            "scheduleType": "dokploy-server",
            "command": "echo cleanup"
        }),
        &owner_a,
    )
    .await;
    let host_sch_id = ok_data(&o_host)["scheduleId"].as_str().unwrap().to_owned();

    let m_list_host = trpc_query(
        server.addr,
        "schedule.list",
        json!({ "id": "ignored", "scheduleType": "dokploy-server" }),
        &member_a,
    )
    .await;
    assert_eq!(err_code(&m_list_host), "FORBIDDEN");

    // 7. Sensitive verification enforced on schedule.delete
    let stale_del = trpc_mutation(
        server.addr,
        "schedule.delete",
        json!({ "scheduleId": sch_a_id }),
        &owner_a_stale,
    )
    .await;
    assert_eq!(err_code(&stale_del), "FORBIDDEN");
    assert!(
        stale_del.raw_body.contains("SENSITIVE_VERIFICATION_REQUIRED"),
        "expected SENSITIVE_VERIFICATION_REQUIRED, got: {}",
        stale_del.raw_body
    );

    for id in [&sch_a_id, &host_sch_id] {
        let del = trpc_mutation(
            server.addr,
            "schedule.delete",
            json!({ "scheduleId": id }),
            &owner_a,
        )
        .await;
        assert_eq!(ok_data(&del), &json!(true));
    }

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn volume_backups_crud_isolation_traversal_and_sensitive() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping volumeBackups integration test: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    seed_user(&server.services, "vb-owner-a", "vb-owner-a@example.com").await;
    seed_user(&server.services, "vb-owner-b", "vb-owner-b@example.com").await;
    seed_org(&server.services, "vb-org-a", "VB Org A", "vb-owner-a", true).await;
    seed_org(&server.services, "vb-org-b", "VB Org B", "vb-owner-b", false).await;

    let owner_a = seed_user_and_session(
        &server.services,
        "vb-owner-a",
        "vb-owner-a@example.com",
        "vb-org-a",
        "owner",
        0,
        true,
    )
    .await;
    let owner_a_stale = seed_user_and_session(
        &server.services,
        "vb-owner-a-stale",
        "vb-owner-a-stale@example.com",
        "vb-org-a",
        "owner",
        600,
        false,
    )
    .await;
    let owner_b = seed_user_and_session(
        &server.services,
        "vb-owner-b",
        "vb-owner-b@example.com",
        "vb-org-b",
        "owner",
        0,
        true,
    )
    .await;

    let (_proj_a, _env_a, pg_a_id, cmp_a_id) =
        seed_project_env_pg_compose(&server.services, "vb-org-a", "vba").await;
    let (_proj_b, _env_b, pg_b_id, _cmp_b_id) =
        seed_project_env_pg_compose(&server.services, "vb-org-b", "vbb").await;

    let create_dest_a = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "VB Dest A",
            "provider": "Minio",
            "accessKey": "AKIA_VB_A",
            "secretAccessKey": "SECRET_VB_A",
            "bucket": "vb-bucket-a",
            "region": "us-east-1",
            "endpoint": "http://10.0.0.21:9000"
        }),
        &owner_a,
    )
    .await;
    let dest_a_id = ok_data(&create_dest_a)["destinationId"]
        .as_str()
        .unwrap()
        .to_owned();

    let create_dest_b = trpc_mutation(
        server.addr,
        "destination.create",
        json!({
            "name": "VB Dest B",
            "provider": "Minio",
            "accessKey": "AKIA_VB_B",
            "secretAccessKey": "SECRET_VB_B",
            "bucket": "vb-bucket-b",
            "region": "us-east-1",
            "endpoint": "http://10.0.0.22:9000"
        }),
        &owner_b,
    )
    .await;
    let dest_b_id = ok_data(&create_dest_b)["destinationId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Valid create
    let create_vb = trpc_mutation(
        server.addr,
        "volumeBackups.create",
        json!({
            "name": "PG Data Volume",
            "volumeName": "vba-pg-app-data",
            "prefix": "volumes/pg",
            "serviceType": "postgres",
            "postgresId": pg_a_id,
            "cronExpression": "0 2 * * *",
            "keepLatestCount": 7,
            "enabled": true,
            "destinationId": dest_a_id
        }),
        &owner_a,
    )
    .await;
    let created_vb = ok_data(&create_vb);
    let vb_id = created_vb["volumeBackupId"].as_str().unwrap().to_owned();

    // 2. List & One
    let list_vb = trpc_query(
        server.addr,
        "volumeBackups.list",
        json!({ "id": pg_a_id, "volumeBackupType": "postgres" }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&list_vb).as_array().unwrap().len(), 1);

    let one_vb = trpc_query(
        server.addr,
        "volumeBackups.one",
        json!({ "volumeBackupId": vb_id }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&one_vb)["volumeName"], "vba-pg-app-data");

    // 3. Exact single-parent-ID validation
    let two_parents = trpc_mutation(
        server.addr,
        "volumeBackups.create",
        json!({
            "name": "Two Parents",
            "volumeName": "vol1",
            "prefix": "p",
            "serviceType": "postgres",
            "postgresId": pg_a_id,
            "composeId": cmp_a_id,
            "cronExpression": "0 2 * * *",
            "destinationId": dest_a_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&two_parents), "BAD_REQUEST");

    let zero_parents = trpc_mutation(
        server.addr,
        "volumeBackups.create",
        json!({
            "name": "Zero Parents",
            "volumeName": "vol1",
            "prefix": "p",
            "serviceType": "postgres",
            "cronExpression": "0 2 * * *",
            "destinationId": dest_a_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&zero_parents), "BAD_REQUEST");

    let mismatch_type = trpc_mutation(
        server.addr,
        "volumeBackups.create",
        json!({
            "name": "Mismatch",
            "volumeName": "vol1",
            "prefix": "p",
            "serviceType": "compose",
            "postgresId": pg_a_id,
            "cronExpression": "0 2 * * *",
            "destinationId": dest_a_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&mismatch_type), "BAD_REQUEST");

    // 4. Cross-org NOT_FOUND on service & destination
    let x_svc = trpc_mutation(
        server.addr,
        "volumeBackups.create",
        json!({
            "name": "Cross Svc",
            "volumeName": "vol1",
            "prefix": "p",
            "serviceType": "postgres",
            "postgresId": pg_b_id,
            "cronExpression": "0 2 * * *",
            "destinationId": dest_a_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_svc), "NOT_FOUND");

    let x_dest = trpc_mutation(
        server.addr,
        "volumeBackups.create",
        json!({
            "name": "Cross Dest",
            "volumeName": "vol1",
            "prefix": "p",
            "serviceType": "postgres",
            "postgresId": pg_a_id,
            "cronExpression": "0 2 * * *",
            "destinationId": dest_b_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&x_dest), "NOT_FOUND");

    // 5. Path traversal rejection on prefix and volumeName
    for bad in ["../escape", "/abs/path", "foo\\bar"] {
        let r_pfx = trpc_mutation(
            server.addr,
            "volumeBackups.create",
            json!({
                "name": "Bad Pfx",
                "volumeName": "vol1",
                "prefix": bad,
                "serviceType": "postgres",
                "postgresId": pg_a_id,
                "cronExpression": "0 2 * * *",
                "destinationId": dest_a_id
            }),
            &owner_a,
        )
        .await;
        assert_eq!(err_code(&r_pfx), "BAD_REQUEST", "bad prefix {bad:?}");

        let r_vol = trpc_mutation(
            server.addr,
            "volumeBackups.create",
            json!({
                "name": "Bad Vol",
                "volumeName": bad,
                "prefix": "ok",
                "serviceType": "postgres",
                "postgresId": pg_a_id,
                "cronExpression": "0 2 * * *",
                "destinationId": dest_a_id
            }),
            &owner_a,
        )
        .await;
        assert_eq!(err_code(&r_vol), "BAD_REQUEST", "bad volumeName {bad:?}");
    }

    // 6. Update works and forbids cross-org destination
    let upd_ok = trpc_mutation(
        server.addr,
        "volumeBackups.update",
        json!({
            "volumeBackupId": vb_id,
            "name": "PG Data Volume Updated",
            "turnOff": true
        }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&upd_ok)["name"], "PG Data Volume Updated");
    assert_eq!(ok_data(&upd_ok)["turnOff"], true);

    let upd_x_dest = trpc_mutation(
        server.addr,
        "volumeBackups.update",
        json!({
            "volumeBackupId": vb_id,
            "destinationId": dest_b_id
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&upd_x_dest), "NOT_FOUND");

    // 7. Sensitive verification enforced on delete and restoreVolumeBackupWithLogs
    let stale_restore = trpc_mutation(
        server.addr,
        "volumeBackups.restoreVolumeBackupWithLogs",
        json!({
            "backupFileName": "volumes/pg/vba-pg-app-data.tar",
            "destinationId": dest_a_id,
            "volumeName": "vba-pg-app-data",
            "id": cmp_a_id,
            "serviceType": "compose"
        }),
        &owner_a_stale,
    )
    .await;
    assert_eq!(err_code(&stale_restore), "FORBIDDEN");
    assert!(
        stale_restore
            .raw_body
            .contains("SENSITIVE_VERIFICATION_REQUIRED"),
        "expected SENSITIVE_VERIFICATION_REQUIRED on restore, got: {}",
        stale_restore.raw_body
    );

    let traversal_restore = trpc_mutation(
        server.addr,
        "volumeBackups.restoreVolumeBackupWithLogs",
        json!({
            "backupFileName": "../evil.tar",
            "destinationId": dest_a_id,
            "volumeName": "vba-pg-app-data",
            "id": cmp_a_id,
            "serviceType": "compose"
        }),
        &owner_a,
    )
    .await;
    assert_eq!(err_code(&traversal_restore), "BAD_REQUEST");

    let stale_del = trpc_mutation(
        server.addr,
        "volumeBackups.delete",
        json!({ "volumeBackupId": vb_id }),
        &owner_a_stale,
    )
    .await;
    assert_eq!(err_code(&stale_del), "FORBIDDEN");
    assert!(
        stale_del.raw_body.contains("SENSITIVE_VERIFICATION_REQUIRED"),
        "expected SENSITIVE_VERIFICATION_REQUIRED, got: {}",
        stale_del.raw_body
    );

    let del = trpc_mutation(
        server.addr,
        "volumeBackups.delete",
        json!({ "volumeBackupId": vb_id }),
        &owner_a,
    )
    .await;
    assert_eq!(ok_data(&del), &json!(true));

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
