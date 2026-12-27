use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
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

const TEST_SECRET: &str = "api-system-test-secret-do-not-use-in-production-0123456789abcdef";
const TEST_PASS: &str = "Str0ng!Pass#2026";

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
    let db_name = format!("dogploy_api_sys_{}_{}", std::process::id(), nanos);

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
        r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#
    ))
    .execute(&admin_pool)
    .await
    .expect("drop temp database");
    admin_pool.close().await;
}

async fn spawn_test_server(pool: PgPool) -> (String, Arc<AppServices>, tokio::task::JoinHandle<()>) {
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
        BasePaths::new("/tmp/dogploy-api-sys-test"),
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
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let sep = b"\r\n\r\n";
    let idx = raw.windows(sep.len()).position(|w| w == sep).expect("sep");
    let head = std::str::from_utf8(&raw[..idx]).expect("utf8 head");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    RawResponse {
        status,
        body: raw[idx + sep.len()..].to_vec(),
    }
}

async fn trpc_query(
    addr: &str,
    path: &str,
    input: Option<Value>,
    cookie: Option<&str>,
) -> RawResponse {
    let mut target = format!("/api/trpc/{path}");
    if let Some(inp) = input {
        let encoded = urlencoding::encode(&json!({ "json": inp }).to_string()).into_owned();
        target.push_str(&format!("?input={encoded}"));
    }
    let headers: Vec<(&str, &str)> = match cookie {
        Some(c) => vec![("Cookie", c)],
        None => vec![],
    };
    send_raw(addr, "GET", &target, &headers, "").await
}

async fn trpc_mutate(
    addr: &str,
    path: &str,
    input: Option<Value>,
    cookie: Option<&str>,
) -> RawResponse {
    let target = format!("/api/trpc/{path}");
    let body = json!({ "json": input.unwrap_or_else(|| json!({})) }).to_string();
    let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
    if let Some(c) = cookie {
        headers.push(("Cookie", c));
    }
    send_raw(addr, "POST", &target, &headers, &body).await
}

fn cookie_header(token: &str) -> String {
    let signed = sign_session_token(token, TEST_SECRET);
    let encoded = urlencoding::encode(&signed);
    format!("{SESSION_COOKIE_NAME}={encoded}")
}

async fn seed_user(pool: &PgPool, user_id: &str, email: &str) {
    let now = Utc::now().naive_utc();
    let created = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "email", "email_verified",
            "createdAt", "created_at", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, 'Test', 'User', $2, true, $3, $4, $4, 'user', false)
        "#,
    )
    .bind(user_id)
    .bind(email)
    .bind(&created)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed user");

    let hash = hash_password(TEST_PASS).expect("hash");
    sqlx::query(
        r#"
        INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
        VALUES ($1, $2, 'credential', $2, $3, $4, $4)
        "#,
    )
    .bind(format!("acc_{user_id}"))
    .bind(user_id)
    .bind(&hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed account");
}

async fn seed_org(pool: &PgPool, org_id: &str, name: &str, slug: &str, owner_id: &str) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(org_id)
    .bind(name)
    .bind(slug)
    .bind(now)
    .bind(owner_id)
    .execute(pool)
    .await
    .expect("seed org");
}

async fn seed_member_session(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    role: &str,
    accessed_services: &[&str],
) -> String {
    let now = Utc::now().naive_utc();
    let services_vec: Vec<String> = accessed_services.iter().map(|s| (*s).to_owned()).collect();
    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default", "accesedServices")
        VALUES ($1, $2, $3, $4, $5, true, $6)
        "#,
    )
    .bind(format!("mem_{user_id}_{org_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .bind(now)
    .bind(&services_vec)
    .execute(pool)
    .await
    .expect("seed member");

    let token = format!("tok_{user_id}_{}", URL_SAFE_NO_PAD.encode(user_id.as_bytes()));
    let expires_at = now + Duration::hours(24);
    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
        VALUES ($1, $2, $3, $4, $4, $5, $6)
        "#,
    )
    .bind(format!("sess_{user_id}"))
    .bind(expires_at)
    .bind(&token)
    .bind(now)
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("seed session");

    cookie_header(&token)
}

async fn seed_project_env(pool: &PgPool, org_id: &str, project_id: &str, project_name: &str, env_id: &str, env_name: &str) {
    let created = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId") VALUES ($1, $2, $3, $4)"#,
    )
    .bind(project_id)
    .bind(project_name)
    .bind(&created)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("seed project");

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "createdAt", "projectId") VALUES ($1, $2, $3, $4)"#,
    )
    .bind(env_id)
    .bind(env_name)
    .bind(&created)
    .bind(project_id)
    .execute(pool)
    .await
    .expect("seed env");
}

#[tokio::test]
async fn overview_router_org_isolation_and_member_allowlist() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) if !v.is_empty() => v,
        _ => {
            eprintln!("skipping overview_router_org_isolation_and_member_allowlist: TEST_DATABASE_URL not set");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, _services, server_handle) = spawn_test_server(pool.clone()).await;

    // Seed two organizations and users.
    seed_user(&pool, "u_owner1", "owner1@example.com").await;
    seed_user(&pool, "u_member1", "member1@example.com").await;
    seed_user(&pool, "u_empty1", "empty1@example.com").await;
    seed_user(&pool, "u_owner2", "owner2@example.com").await;

    seed_org(&pool, "org_1", "Org One", "org-one", "u_owner1").await;
    seed_org(&pool, "org_2", "Org Two", "org-two", "u_owner2").await;

    let c_owner1 = seed_member_session(&pool, "u_owner1", "org_1", "owner", &[]).await;
    let c_member1 =
        seed_member_session(&pool, "u_member1", "org_1", "member", &["app_1", "pg_1"]).await;
    let c_empty1 = seed_member_session(&pool, "u_empty1", "org_1", "member", &[]).await;
    let c_owner2 = seed_member_session(&pool, "u_owner2", "org_2", "owner", &[]).await;

    // Projects & environments
    seed_project_env(&pool, "org_1", "proj_1", "Alpha", "env_1", "production").await;
    seed_project_env(&pool, "org_2", "proj_2", "Beta", "env_2", "staging").await;

    let created = "2026-01-01T10:00:00.000Z";
    let deploy_at = "2026-01-02T12:30:00.000Z";

    // Server in org_1
    sqlx::query(
        r#"INSERT INTO "server" ("serverId", "name", "ipAddress", "port", "username", "appName", "createdAt", "organizationId")
           VALUES ('srv_1', 'worker-1', '10.0.0.1', 22, 'root', 'srv-app-1', $1, 'org_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed server");

    // Seed all 8 service types in org_1 (with sensitive values that must never leak).
    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "env", "icon", "createdAt", "environmentId", "serverId")
           VALUES ('app_1', 'Web App', 'web-app-1', 'SECRET_ENV=enc:v1:abc', 'https://example.com/icon.png', $1, 'env_1', 'srv_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed app_1");

    sqlx::query(
        r#"INSERT INTO "compose" ("composeId", "name", "appName", "env", "createdAt", "environmentId")
           VALUES ('cmp_1', 'Stack One', 'stack-1', 'COMPOSE_SECRET=enc:v1:def', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed cmp_1");

    sqlx::query(
        r#"INSERT INTO "postgres" ("postgresId", "name", "appName", "databaseName", "databaseUser", "databasePassword", "dockerImage", "createdAt", "environmentId")
           VALUES ('pg_1', 'Main PG', 'pg-1', 'appdb', 'pguser', 'super-secret-pg-pw', 'postgres:16', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed pg_1");

    sqlx::query(
        r#"INSERT INTO "mysql" ("mysqlId", "name", "appName", "databaseName", "databaseUser", "databasePassword", "rootPassword", "dockerImage", "createdAt", "environmentId")
           VALUES ('my_1', 'Main MySQL', 'my-1', 'mydb', 'myuser', 'secret-my-pw', 'secret-my-root', 'mysql:8', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed my_1");

    sqlx::query(
        r#"INSERT INTO "mariadb" ("mariadbId", "name", "appName", "databaseName", "databaseUser", "databasePassword", "rootPassword", "dockerImage", "createdAt", "environmentId")
           VALUES ('ma_1', 'Main Maria', 'ma-1', 'madb', 'mauser', 'secret-ma-pw', 'secret-ma-root', 'mariadb:11', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed ma_1");

    sqlx::query(
        r#"INSERT INTO "mongo" ("mongoId", "name", "appName", "databaseUser", "databasePassword", "createdAt", "environmentId")
           VALUES ('mo_1', 'Main Mongo', 'mo-1', 'mouser', 'secret-mo-pw', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed mo_1");

    sqlx::query(
        r#"INSERT INTO "redis" ("redisId", "name", "appName", "password", "dockerImage", "createdAt", "environmentId")
           VALUES ('rd_1', 'Main Redis', 'rd-1', 'secret-rd-pw', 'redis:7', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed rd_1");

    sqlx::query(
        r#"INSERT INTO "libsql" ("libsqlId", "name", "appName", "databaseUser", "databasePassword", "dockerImage", "createdAt", "environmentId")
           VALUES ('ls_1', 'Main LibSQL', 'ls-1', 'lsuser', 'secret-ls-pw', 'ghcr.io/tursodatabase/libsql-server:latest', $1, 'env_1')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed ls_1");

    // Org 2 service (must not leak to org_1).
    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "createdAt", "environmentId")
           VALUES ('app_2', 'Beta App', 'beta-app-2', $1, 'env_2')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed app_2");

    // Deployments for app_1 and cmp_1 to verify lastDeployAt.
    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "logPath", "createdAt", "applicationId", "composeId", "status")
           VALUES ('dep_app1_old', 'old', '/tmp/1', $1, 'app_1', NULL, 'done'),
                  ('dep_app1_new', 'new', '/tmp/2', $2, 'app_1', NULL, 'done'),
                  ('dep_cmp1', 'cmp', '/tmp/3', $2, NULL, 'cmp_1', 'running')"#,
    )
    .bind(created)
    .bind(deploy_at)
    .execute(&pool)
    .await
    .expect("seed deployments");

    // Domains in org_1 (app_1, cmp_1, preview of app_1) and org_2 (app_2).
    sqlx::query(
        r#"INSERT INTO "preview_deployments" ("previewDeploymentId", "appName", "applicationId", "createdAt")
           VALUES ('prev_1', 'web-app-1-pr-1', 'app_1', $1)"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed preview");

    sqlx::query(
        r#"INSERT INTO "domain" ("domainId", "host", "https", "port", "path", "domainType", "uniqueConfigKey", "createdAt", "applicationId", "composeId", "previewDeploymentId", "enabled")
           VALUES ('dom_app1', 'app1.example.com', true, 3000, '/', 'application', 1, $1, 'app_1', NULL, NULL, true),
                  ('dom_cmp1', 'cmp1.example.com', false, 8080, '/api', 'compose', 2, $1, NULL, 'cmp_1', NULL, true),
                  ('dom_prev1', 'pr1.app1.example.com', true, 3000, '/', 'preview', 3, $1, NULL, NULL, 'prev_1', true),
                  ('dom_app2', 'app2.example.com', true, 3000, '/', 'application', 4, $1, 'app_2', NULL, NULL, true)"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed domains");

    // Destinations (with secret keys that must NEVER leak).
    sqlx::query(
        r#"INSERT INTO "destination" ("destinationId", "name", "accessKey", "secretAccessKey", "bucket", "region", "endpoint", "encryptionKey", "organizationId")
           VALUES ('dst_1', 'Org1 S3', 'AKIA_SECRET_KEY_1', 'SUPER_SECRET_S3_1', 'b1', 'us-east-1', 'https://s3.example.com', 'enc:v1:dstkey', 'org_1'),
                  ('dst_2', 'Org2 S3', 'AKIA_SECRET_KEY_2', 'SUPER_SECRET_S3_2', 'b2', 'us-east-1', 'https://s3.example.com', NULL, 'org_2')"#,
    )
    .execute(&pool)
    .await
    .expect("seed destinations");

    // Backups: pg_1 in org_1, ownerless (Dokploy Server) in org_1, and org_2 backup.
    sqlx::query(
        r#"INSERT INTO "backup" ("backupId", "appName", "schedule", "enabled", "database", "prefix", "destinationId", "keepLatestCount", "backupType", "databaseType", "postgresId")
           VALUES ('bak_pg1', 'pg-bak', '0 3 * * *', true, 'appdb', 'pg/', 'dst_1', 7, 'database', 'postgres', 'pg_1'),
                  ('bak_sys1', 'sys-bak', '0 4 * * *', true, 'dokploy', 'sys/', 'dst_1', 3, 'database', 'web-server', NULL),
                  ('bak_org2', 'org2-bak', '0 5 * * *', true, 'other', 'o2/', 'dst_2', 5, 'database', 'web-server', NULL)"#,
    )
    .execute(&pool)
    .await
    .expect("seed backups");

    // Volume backups: cmp_1 in org_1, org_2 volume backup.
    sqlx::query(
        r#"INSERT INTO "volume_backup" ("volumeBackupId", "name", "volumeName", "prefix", "serviceType", "appName", "serviceName", "cronExpression", "keepLatestCount", "enabled", "composeId", "createdAt", "destinationId")
           VALUES ('vb_cmp1', 'Stack Vol', 'stack_data', 'vol/', 'compose', 'stack-1', 'web', '0 2 * * *', 4, true, 'cmp_1', $1, 'dst_1'),
                  ('vb_org2', 'Org2 Vol', 'o2_data', 'vol2/', 'application', 'beta-app-2', NULL, '0 2 * * *', 4, true, NULL, $1, 'dst_2')"#,
    )
    .bind(created)
    .execute(&pool)
    .await
    .expect("seed volume_backups");

    // Backup run deployments.
    sqlx::query(
        r#"INSERT INTO "deployment" ("deploymentId", "title", "logPath", "createdAt", "startedAt", "finishedAt", "status", "backupId", "volumeBackupId")
           VALUES ('dep_bak_pg1', 'PG backup', '/tmp/b1', $1, $1, $2, 'done', 'bak_pg1', NULL),
                  ('dep_bak_sys1', 'Sys backup', '/tmp/b2', $1, $1, $2, 'done', 'bak_sys1', NULL),
                  ('dep_bak_org2', 'Org2 backup', '/tmp/b3', $1, $1, $2, 'done', 'bak_org2', NULL),
                  ('dep_vb_cmp1', 'Vol backup', '/tmp/vb1', $2, $2, $2, 'running', NULL, 'vb_cmp1'),
                  ('dep_vb_org2', 'Org2 Vol backup', '/tmp/vb2', $2, $2, $2, 'done', NULL, 'vb_org2')"#,
    )
    .bind(created)
    .bind(deploy_at)
    .execute(&pool)
    .await
    .expect("seed backup deployments");

    // 1. Unauthenticated access rejected on all 4 procedures.
    for proc in [
        "overview.services",
        "overview.domains",
        "overview.backups",
        "overview.backupSchedules",
    ] {
        let res = trpc_query(&addr, proc, None, None).await;
        assert_eq!(res.trpc_error_code(), "UNAUTHORIZED", "expected UNAUTHORIZED for {proc}");
    }

    // 2. overview.services — org isolation, all 8 types, lastDeployAt, no secret leakage.
    let res = trpc_query(&addr, "overview.services", None, Some(&c_owner1)).await;
    assert_eq!(res.status, 200, "{}", res.text());
    let raw_services = res.text();
    for forbidden in [
        "enc:v1:",
        "SECRET_ENV",
        "COMPOSE_SECRET",
        "super-secret-pg-pw",
        "secret-my-pw",
        "secret-ma-pw",
        "secret-mo-pw",
        "secret-rd-pw",
        "secret-ls-pw",
    ] {
        assert!(!raw_services.contains(forbidden), "leaked secret {forbidden}");
    }
    let services = res.trpc_data();
    let arr = services.as_array().expect("services array");
    assert_eq!(arr.len(), 8, "org_1 should have 8 services, got {arr:?}");
    let app1 = arr.iter().find(|s| s["id"] == "app_1").expect("app_1 present");
    assert_eq!(app1["type"], "application");
    assert_eq!(app1["serverName"], "worker-1");
    assert_eq!(app1["projectName"], "Alpha");
    assert_eq!(app1["environmentName"], "production");
    assert_eq!(app1["lastDeployAt"], deploy_at);
    assert_eq!(app1["icon"], "https://example.com/icon.png");
    let pg1 = arr.iter().find(|s| s["id"] == "pg_1").expect("pg_1 present");
    assert_eq!(pg1["type"], "postgres");
    assert!(pg1["lastDeployAt"].is_null());
    assert!(pg1["icon"].is_null());
    assert!(arr.iter().all(|s| s["id"] != "app_2"), "org_2 service leaked");

    // Member allowlist scoping for overview.services.
    let m_res = trpc_query(&addr, "overview.services", None, Some(&c_member1)).await;
    assert_eq!(m_res.status, 200);
    let mut m_ids: Vec<String> = m_res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    m_ids.sort();
    assert_eq!(m_ids, vec!["app_1", "pg_1"]);

    let e_res = trpc_query(&addr, "overview.services", None, Some(&c_empty1)).await;
    assert_eq!(e_res.trpc_data().as_array().unwrap().len(), 0);

    // 3. overview.domains — org isolation + preview inheritance + member allowlist.
    let d_res = trpc_query(&addr, "overview.domains", None, Some(&c_owner1)).await;
    assert_eq!(d_res.status, 200, "{}", d_res.text());
    let mut d_ids: Vec<String> = d_res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["domainId"].as_str().unwrap().to_owned())
        .collect();
    d_ids.sort();
    assert_eq!(d_ids, vec!["dom_app1", "dom_cmp1", "dom_prev1"]);
    let prev_dom = d_res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["domainId"] == "dom_prev1")
        .cloned()
        .expect("dom_prev1");
    assert_eq!(prev_dom["serviceOwnerId"], "app_1");
    assert_eq!(prev_dom["serviceOwnerType"], "application");
    assert_eq!(prev_dom["domainType"], "preview");
    assert_eq!(prev_dom["projectName"], "Alpha");
    assert_eq!(prev_dom["environmentName"], "production");

    let dm_res = trpc_query(&addr, "overview.domains", None, Some(&c_member1)).await;
    let mut dm_ids: Vec<String> = dm_res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["domainId"].as_str().unwrap().to_owned())
        .collect();
    dm_ids.sort();
    assert_eq!(dm_ids, vec!["dom_app1", "dom_prev1"]);

    let de_res = trpc_query(&addr, "overview.domains", None, Some(&c_empty1)).await;
    assert_eq!(de_res.trpc_data().as_array().unwrap().len(), 0);

    // 4. overview.backups — org isolation, no secret keys, ownerless visible to member.
    let b_res = trpc_query(&addr, "overview.backups", None, Some(&c_owner1)).await;
    assert_eq!(b_res.status, 200, "{}", b_res.text());
    let b_raw = b_res.text();
    for secret in ["AKIA_SECRET_KEY", "SUPER_SECRET_S3", "enc:v1:dstkey"] {
        assert!(!b_raw.contains(secret), "leaked destination secret {secret}");
    }
    let b_arr = b_res.trpc_data();
    let mut b_ids: Vec<String> = b_arr
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap().to_owned())
        .collect();
    b_ids.sort();
    assert_eq!(b_ids, vec!["bak_pg1", "bak_sys1", "vb_cmp1"]);
    let vb = b_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == "vb_cmp1")
        .expect("vb_cmp1");
    assert_eq!(vb["kind"], "volumeBackup");
    assert_eq!(vb["destinationName"], "Org1 S3");
    assert_eq!(vb["serviceOwnerId"], "cmp_1");
    assert_eq!(vb["serviceOwnerType"], "compose");
    assert_eq!(vb["target"], "stack_data");

    let sys = b_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == "bak_sys1")
        .expect("bak_sys1");
    assert_eq!(sys["serviceName"], "Dokploy Server");
    assert_eq!(sys["serviceOwnerType"], "web-server");

    let bm_res = trpc_query(&addr, "overview.backups", None, Some(&c_member1)).await;
    let mut bm_ids: Vec<String> = bm_res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap().to_owned())
        .collect();
    bm_ids.sort();
    assert_eq!(bm_ids, vec!["bak_pg1", "bak_sys1"]);

    let be_res = trpc_query(&addr, "overview.backups", None, Some(&c_empty1)).await;
    assert_eq!(be_res.trpc_data().as_array().unwrap().len(), 0);

    // 5. overview.backupSchedules — org isolation, lastRun, member allowlist.
    let s_res = trpc_query(&addr, "overview.backupSchedules", None, Some(&c_owner1)).await;
    assert_eq!(s_res.status, 200, "{}", s_res.text());
    let s_arr = s_res.trpc_data();
    let mut s_ids: Vec<String> = s_arr
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    s_ids.sort();
    assert_eq!(s_ids, vec!["bak_pg1", "bak_sys1", "vb_cmp1"]);
    let pg_sched = s_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "bak_pg1")
        .expect("bak_pg1 sched");
    assert_eq!(pg_sched["schedule"], "0 3 * * *");
    assert_eq!(pg_sched["enabled"], true);
    assert_eq!(pg_sched["lastRun"]["status"], "done");
    assert_eq!(pg_sched["lastRun"]["createdAt"], created);

    let sm_res = trpc_query(&addr, "overview.backupSchedules", None, Some(&c_member1)).await;
    let mut sm_ids: Vec<String> = sm_res
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    sm_ids.sort();
    assert_eq!(sm_ids, vec!["bak_pg1", "bak_sys1"]);

    let se_res = trpc_query(&addr, "overview.backupSchedules", None, Some(&c_empty1)).await;
    assert_eq!(se_res.trpc_data().as_array().unwrap().len(), 0);

    // Org 2 sees only org_2 data across all 4 endpoints.
    let o2_svc = trpc_query(&addr, "overview.services", None, Some(&c_owner2)).await;
    assert_eq!(o2_svc.trpc_data().as_array().unwrap().len(), 1);
    assert_eq!(o2_svc.trpc_data()[0]["id"], "app_2");

    let o2_dom = trpc_query(&addr, "overview.domains", None, Some(&c_owner2)).await;
    assert_eq!(o2_dom.trpc_data().as_array().unwrap().len(), 1);
    assert_eq!(o2_dom.trpc_data()[0]["domainId"], "dom_app2");

    let o2_bak = trpc_query(&addr, "overview.backups", None, Some(&c_owner2)).await;
    assert_eq!(o2_bak.trpc_data().as_array().unwrap().len(), 2);

    let o2_sch = trpc_query(&addr, "overview.backupSchedules", None, Some(&c_owner2)).await;
    assert_eq!(o2_sch.trpc_data().as_array().unwrap().len(), 2);

    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn user_remaining_18_procedures_and_security() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) if !v.is_empty() => v,
        _ => {
            eprintln!("skipping user_remaining_18_procedures_and_security: TEST_DATABASE_URL not set");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, _services, server_handle) = spawn_test_server(pool.clone()).await;

    // Seed Org 1 (owner1, member1) and Org 2 (owner2, member2)
    seed_user(&pool, "u_owner1", "owner1@example.com").await;
    seed_user(&pool, "u_member1", "member1@example.com").await;
    seed_user(&pool, "u_owner2", "owner2@example.com").await;
    seed_user(&pool, "u_member2", "member2@example.com").await;

    seed_org(&pool, "org_1", "Org One", "org-one", "u_owner1").await;
    seed_org(&pool, "org_2", "Org Two", "org-two", "u_owner2").await;

    let c_owner1 = seed_member_session(&pool, "u_owner1", "org_1", "owner", &[]).await;
    let c_member1 = seed_member_session(&pool, "u_member1", "org_1", "member", &[]).await;
    let _c_owner2 = seed_member_session(&pool, "u_owner2", "org_2", "owner", &[]).await;
    let _c_member2 = seed_member_session(&pool, "u_member2", "org_2", "member", &[]).await;

    // Mark owner1's session as sensitive-verified (seed_user already created credential account with TEST_PASS)
    let owner1_pw = TEST_PASS;
    sqlx::query(r#"UPDATE "session" SET "sensitive_verified_at" = now() WHERE "user_id" = 'u_owner1'"#)
        .execute(&pool)
        .await
        .expect("mark owner1 sensitive verified");

    // 1. user.session (public)
    let unauth_sess = trpc_query(&addr, "user.session", None, None).await;
    assert_eq!(unauth_sess.status, 200);
    assert!(unauth_sess.trpc_data().is_null());

    let auth_sess = trpc_query(&addr, "user.session", None, Some(&c_owner1)).await;
    assert_eq!(auth_sess.status, 200);
    assert_eq!(auth_sess.trpc_data()["user"]["id"], "u_owner1");
    assert_eq!(auth_sess.trpc_data()["session"]["activeOrganizationId"], "org_1");

    // 2. signInRequirementStatus & signInRequirementOrgs
    sqlx::query(r#"UPDATE "organization" SET "sign_in_requirement" = 'two_factor' WHERE "id" = 'org_1'"#)
        .execute(&pool)
        .await
        .expect("set sign_in_requirement");
    let sir_status = trpc_query(&addr, "user.signInRequirementStatus", None, Some(&c_owner1)).await;
    assert_eq!(sir_status.status, 200);
    assert_eq!(sir_status.trpc_data()["userId"], "u_owner1");
    assert_eq!(sir_status.trpc_data()["hasPassword"], true);
    assert_eq!(sir_status.trpc_data()["hasPasskey"], false);
    assert_eq!(sir_status.trpc_data()["organization"]["id"], "org_1");

    let sir_orgs = trpc_query(&addr, "user.signInRequirementOrgs", None, Some(&c_owner1)).await;
    assert_eq!(sir_orgs.status, 200);
    assert_eq!(sir_orgs.trpc_data()["twoFactor"].as_array().unwrap().len(), 1);
    assert_eq!(sir_orgs.trpc_data()["twoFactor"][0]["id"], "org_1");

    // 3. listImpersonatableUsers & deleteAccountByEmail (always FORBIDDEN in self-hosted OSS)
    let imp = trpc_query(&addr, "user.listImpersonatableUsers", Some(json!({ "search": "" })), Some(&c_owner1)).await;
    assert_eq!(imp.trpc_error_code(), "FORBIDDEN");

    let del_by_email = trpc_mutate(&addr, "user.deleteAccountByEmail", Some(json!({ "email": "member1@example.com" })), Some(&c_owner1)).await;
    assert_eq!(del_by_email.trpc_error_code(), "FORBIDDEN");

    // 4. listSessions & cross-org revokeSession denied
    let sessions = trpc_query(&addr, "user.listSessions", None, Some(&c_owner1)).await;
    assert_eq!(sessions.status, 200);
    let sess_arr = sessions.trpc_data().as_array().unwrap().clone();
    assert_eq!(sess_arr.len(), 2); // owner1 + member1 in org_1 only (no org_2!)
    assert!(!sessions.text().contains("token\":"));

    // Grab member2's session id (in org_2)
    let member2_sess_id: String = sqlx::query_scalar(
        r#"SELECT "id" FROM "session" WHERE "user_id" = 'u_member2' LIMIT 1"#,
    )
    .fetch_one(&pool)
    .await
    .expect("member2 sess");
    let revoke_cross = trpc_mutate(&addr, "user.revokeSession", Some(json!({ "sessionId": member2_sess_id })), Some(&c_owner1)).await;
    assert_eq!(revoke_cross.trpc_error_code(), "NOT_FOUND");
    let still_exists: bool = sqlx::query_scalar(r#"SELECT EXISTS(SELECT 1 FROM "session" WHERE "id" = $1)"#)
        .bind(&member2_sess_id)
        .fetch_one(&pool)
        .await
        .expect("check session still exists");
    assert!(still_exists, "cross-org session must not be deleted");

    // Member cannot revoke owner1's session
    let owner1_sess_id: String = sqlx::query_scalar(
        r#"SELECT "id" FROM "session" WHERE "user_id" = 'u_owner1' LIMIT 1"#,
    )
    .fetch_one(&pool)
    .await
    .expect("owner1 sess");
    let revoke_owner = trpc_mutate(&addr, "user.revokeSession", Some(json!({ "sessionId": owner1_sess_id })), Some(&c_member1)).await;
    assert_eq!(revoke_owner.trpc_error_code(), "FORBIDDEN");

    // Cannot revoke own current session
    let revoke_self = trpc_mutate(&addr, "user.revokeSession", Some(json!({ "sessionId": owner1_sess_id })), Some(&c_owner1)).await;
    assert_eq!(revoke_self.trpc_error_code(), "BAD_REQUEST");

    // 5. cross-org assignPermissions denied
    let assign_cross = trpc_mutate(
        &addr,
        "user.assignPermissions",
        Some(json!({ "id": "u_member2", "canCreateProjects": true })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(assign_cross.trpc_error_code(), "NOT_FOUND");
    let m2_can_create: bool = sqlx::query_scalar(
        r#"SELECT "canCreateProjects" FROM "member" WHERE "user_id" = 'u_member2' AND "organization_id" = 'org_2'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("check member2 perms");
    assert!(!m2_can_create, "cross-org member perms must not be modified");

    // Same-org assignPermissions works
    let assign_ok = trpc_mutate(
        &addr,
        "user.assignPermissions",
        Some(json!({ "id": "u_member1", "canCreateProjects": true, "accessedProjects": ["proj_a"] })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(assign_ok.status, 200);
    let (m1_can_create, m1_projects): (bool, Vec<String>) = sqlx::query_as(
        r#"SELECT "canCreateProjects", "accesedProjects" FROM "member" WHERE "user_id" = 'u_member1' AND "organization_id" = 'org_1'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("check member1 perms");
    assert!(m1_can_create);
    assert_eq!(m1_projects, vec!["proj_a"]);

    // 6. cross-org remove denied
    let remove_cross = trpc_mutate(&addr, "user.remove", Some(json!({ "userId": "u_member2" })), Some(&c_owner1)).await;
    assert_eq!(remove_cross.trpc_error_code(), "NOT_FOUND");
    let m2_exists: bool = sqlx::query_scalar(r#"SELECT EXISTS(SELECT 1 FROM "user" WHERE "id" = 'u_member2')"#)
        .fetch_one(&pool)
        .await
        .expect("check u_member2 exists");
    assert!(m2_exists, "cross-org user must not be deleted");

    // 7. getInvitations, getUserByToken, sendInvitation
    sqlx::query(
        r#"INSERT INTO "invitation" ("id", "organization_id", "email", "role", "status", "expires_at", "inviter_id", "created_at")
           VALUES ('inv_1', 'org_1', 'owner1@example.com', 'member', 'pending', now() + interval '1 day', 'u_owner1', now()),
                  ('inv_other', 'org_2', 'newbie@example.com', 'member', 'pending', now() + interval '1 day', 'u_owner2', now())"#,
    )
    .execute(&pool)
    .await
    .expect("seed invitations");

    let invs = trpc_query(&addr, "user.getInvitations", None, Some(&c_owner1)).await;
    assert_eq!(invs.status, 200);
    assert_eq!(invs.trpc_data().as_array().unwrap().len(), 1);
    assert_eq!(invs.trpc_data()[0]["id"], "inv_1");
    assert_eq!(invs.trpc_data()[0]["organization"]["id"], "org_1");

    let by_tok = trpc_query(&addr, "user.getUserByToken", Some(json!({ "token": "inv_1" })), None).await;
    assert_eq!(by_tok.status, 200);
    assert_eq!(by_tok.trpc_data()["email"], "owner1@example.com");
    assert_eq!(by_tok.trpc_data()["isExpired"], false);
    assert_eq!(by_tok.trpc_data()["userAlreadyExists"], true);

    // Seed email + notification in org_1
    sqlx::query(
        r#"INSERT INTO "email" ("emailId", "smtpServer", "smtpPort", "username", "password", "fromAddress", "toAddress")
           VALUES ('em_1', 'smtp.example.com', 587, 'u', 'p', 'noreply@example.com', ARRAY['a@b.com'])"#,
    )
    .execute(&pool)
    .await
    .expect("seed email");
    sqlx::query(
        r#"INSERT INTO "notification" ("notificationId", "name", "appDeploy", "appBuildError", "databaseBackup", "volumeBackup", "dokployRestart", "dokployBackup", "dockerCleanup", "serverThreshold", "notificationType", "createdAt", "emailId", "organizationId")
           VALUES ('notif_1', 'SMTP', false, false, false, false, false, false, false, false, 'email', '2026-01-01T00:00:00.000Z', 'em_1', 'org_1')"#,
    )
    .execute(&pool)
    .await
    .expect("seed notif");

    // Cross-org sendInvitation denied
    let send_cross = trpc_mutate(
        &addr,
        "user.sendInvitation",
        Some(json!({ "invitationId": "inv_other", "notificationId": "notif_1" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(send_cross.trpc_error_code(), "NOT_FOUND");

    let send_ok = trpc_mutate(
        &addr,
        "user.sendInvitation",
        Some(json!({ "invitationId": "inv_1", "notificationId": "notif_1" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(send_ok.status, 200);
    assert!(send_ok.trpc_data().as_str().unwrap().contains("/invitation?token=inv_1"));

    // 8. generateToken
    let tok = trpc_mutate(&addr, "user.generateToken", None, Some(&c_owner1)).await;
    assert_eq!(tok.status, 200);
    assert!(tok.trpc_data().as_str().unwrap().len() >= 16);

    // 9. getBookmarkedTemplates & toggleTemplateBookmark
    let bm0 = trpc_query(&addr, "user.getBookmarkedTemplates", None, Some(&c_owner1)).await;
    assert_eq!(bm0.status, 200);
    assert_eq!(bm0.trpc_data(), json!([]));

    let t1 = trpc_mutate(&addr, "user.toggleTemplateBookmark", Some(json!({ "templateId": "tpl-next" })), Some(&c_owner1)).await;
    assert_eq!(t1.status, 200);
    assert_eq!(t1.trpc_data()["isBookmarked"], true);

    let bm1 = trpc_query(&addr, "user.getBookmarkedTemplates", None, Some(&c_owner1)).await;
    assert_eq!(bm1.trpc_data(), json!(["tpl-next"]));

    let t2 = trpc_mutate(&addr, "user.toggleTemplateBookmark", Some(json!({ "templateId": "tpl-next" })), Some(&c_owner1)).await;
    assert_eq!(t2.trpc_data()["isBookmarked"], false);

    // 10. createUserWithCredentials: enforces MAX_PASSWORD_BYTES=72 & normalize_email
    let too_long_pw = format!("Aa1!{}", "x".repeat(72));
    let long_res = trpc_mutate(
        &addr,
        "user.createUserWithCredentials",
        Some(json!({ "email": "NewUser@Example.COM", "password": too_long_pw, "role": "member" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(long_res.trpc_error_code(), "BAD_REQUEST");

    let owner_role_res = trpc_mutate(
        &addr,
        "user.createUserWithCredentials",
        Some(json!({ "email": "NewUser@Example.COM", "password": "Str0ng!Password", "role": "owner" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(owner_role_res.trpc_error_code(), "FORBIDDEN");

    let create_ok = trpc_mutate(
        &addr,
        "user.createUserWithCredentials",
        Some(json!({ "email": "  NewUser@Example.COM  ", "password": "Str0ng!Password", "role": "member" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(create_ok.status, 200);
    assert_eq!(create_ok.trpc_data()["email"], "newuser@example.com");
    assert_eq!(create_ok.trpc_data()["role"], "member");

    // 11. requestAccountDeletionCode & deleteAccount (hashed, expiring, constant-time verify)
    let bad_pw_del = trpc_mutate(
        &addr,
        "user.requestAccountDeletionCode",
        Some(json!({ "password": "WrongPassword!1" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(bad_pw_del.trpc_error_code(), "BAD_REQUEST");

    let req_code = trpc_mutate(
        &addr,
        "user.requestAccountDeletionCode",
        Some(json!({ "password": owner1_pw })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(req_code.status, 200);
    assert_eq!(req_code.trpc_data()["expiresInMinutes"], 15);

    // Wrong code fails closed
    let bad_code = trpc_mutate(&addr, "user.deleteAccount", Some(json!({ "code": "000000" })), Some(&c_owner1)).await;
    assert_eq!(bad_code.trpc_error_code(), "BAD_REQUEST");

    // Expired code fails closed (inject expired hash directly)
    let valid_code = "123456";
    let valid_hash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(valid_code.as_bytes()))
    };
    sqlx::query(
        r#"UPDATE "verification" SET "value" = $1, "expires_at" = now() - interval '1 minute' WHERE "identifier" = 'account-deletion:u_owner1'"#,
    )
    .bind(&valid_hash)
    .execute(&pool)
    .await
    .expect("expire deletion code");
    let expired_del = trpc_mutate(&addr, "user.deleteAccount", Some(json!({ "code": valid_code })), Some(&c_owner1)).await;
    assert_eq!(expired_del.trpc_error_code(), "BAD_REQUEST");

    // Valid non-expired code deletes account
    sqlx::query(
        r#"INSERT INTO "verification" ("id", "identifier", "value", "expires_at", "created_at", "updated_at")
           VALUES ('ver_del1', 'account-deletion:u_owner1', $1, now() + interval '10 minutes', now(), now())"#,
    )
    .bind(&valid_hash)
    .execute(&pool)
    .await
    .expect("re-insert valid deletion code");
    let ok_del = trpc_mutate(&addr, "user.deleteAccount", Some(json!({ "code": valid_code })), Some(&c_owner1)).await;
    assert_eq!(ok_del.status, 200);
    let owner1_exists: bool = sqlx::query_scalar(r#"SELECT EXISTS(SELECT 1 FROM "user" WHERE "id" = 'u_owner1')"#)
        .fetch_one(&pool)
        .await
        .expect("check u_owner1 deleted");
    assert!(!owner1_exists);

    // 12. Ensure explicitly unported procedures still return 501 NOT_IMPLEMENTED
    for unported in ["user.getBackups", "user.getMonitoringStatus", "user.getServerMetrics", "user.listPasskeys"] {
        let res = trpc_query(&addr, unported, None, Some(&c_member1)).await;
        assert_eq!(res.status, 501, "{unported} must remain 501");
    }

    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
