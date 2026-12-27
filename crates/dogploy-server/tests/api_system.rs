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

#[derive(Clone)]
struct RecordingSecuritySsh {
    authorized_key: russh::keys::PublicKey,
    commands: Arc<std::sync::Mutex<Vec<String>>>,
}

impl russh::server::Server for RecordingSecuritySsh {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl russh::server::Handler for RecordingSecuritySsh {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        if (user == "root" || user == "deploy")
            && key.public_key.key_data() == self.authorized_key.key_data()
        {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.commands.lock().unwrap().push(cmd.clone());
        session.channel_success(channel)?;

        let out = if cmd.contains("<<bans") && cmd.contains("<<config") {
            "<<status\ninstalled=true\nactive=true\n<<jails\nsshd|3|10|203.0.113.5 198.51.100.7\ndokploy-manual|0|1|192.0.2.9\n<<bans\nsshd|203.0.113.5 2026-12-01 10:00:00 + 3600 = 2026-12-01 11:00:00\ndokploy-manual|192.0.2.9 2026-12-01 09:00:00 + -1 = 2026-12-01 08:59:59\n<<config\n[DEFAULT]\nbantime = 7200\nfindtime = 600\nmaxretry = 4\nignoreip = 127.0.0.1/8 ::1 198.51.100.20\n".to_owned()
        } else if cmd.contains("<<ss") && cmd.contains("<<ufw") {
            "<<ss\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\ntcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:((\"postgres\",pid=200,fd=4))\ntcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:((\"redis-server\",pid=300,fd=5))\n<<containers\nweb\t0.0.0.0:8080->80/tcp\n<<services\napi\t*:2375->2375/tcp\n<<ufw\ninstalled=true\nactive=true\ndefaultIncoming=deny\n".to_owned()
        } else if cmd.contains("<<sshd") && cmd.contains("<<keys") {
            "<<sshd\nport 22\npermitrootlogin prohibit-password\npasswordauthentication no\npubkeyauthentication yes\nmaxauthtries 4\n<<dropin\npresent=true\n<<keys\n1|256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA admin@laptop (ED25519)\n2|256 SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB user@home (ED25519)\n".to_owned()
        } else if cmd.contains("<<pending") && cmd.contains("<<reboot") {
            "<<status\nsupported=true\nrebootRequired=true\ncheckSucceeded=true\nlistsUpdatedAt=1735689600\n<<pending\nopenssl\nopenssh-server\n<<reboot\nlinux-image-6.8\n".to_owned()
        } else if cmd.contains("<<sessions") && cmd.contains("<<failedSummary") {
            "<<sessions\nroot pts/0 2026-12-27 08:00 (203.0.113.10)\n<<logins\nroot pts/0 203.0.113.10 Sun Dec 27 08:00 - 09:00 (01:00)\n<<failed\n12 198.51.100.42\n3 not-an-ip\n<<failedSummary\n12 1\n<<failedSource\njournal\n".to_owned()
        } else {
            String::new()
        };

        if !out.is_empty() {
            session.data(channel, out.into_bytes())?;
        }
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn spawn_security_ssh_server(
    authorized_key: russh::keys::PublicKey,
) -> (u16, Arc<std::sync::Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    use russh::server::Server as _;
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let host_key = russh::keys::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("generate host key");
    let mut config = russh::server::Config::default();
    config.keys = vec![host_key];
    config.methods = russh::MethodSet::from([russh::MethodKind::PublicKey].as_slice());
    config.auth_rejection_time = std::time::Duration::from_millis(10);
    config.inactivity_timeout = Some(std::time::Duration::from_secs(30));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock ssh");
    let port = listener.local_addr().unwrap().port();
    let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut handler = RecordingSecuritySsh {
        authorized_key,
        commands: Arc::clone(&commands),
    };
    let handle = tokio::spawn(async move {
        let _ = handler.run_on_socket(config, &listener).await;
    });
    (port, commands, handle)
}

#[tokio::test]
async fn server_security_all_12_procedures_and_security_guards() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping server_security test: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone()).await;

    // Seed orgs & users
    seed_user(&pool, "sec_owner1", "sec-owner1@example.com").await;
    seed_user(&pool, "sec_member1", "sec-member1@example.com").await;
    seed_user(&pool, "sec_owner2", "sec-owner2@example.com").await;
    seed_org(&pool, "sec_org1", "Sec Org 1", "sec-org-1", "sec_owner1").await;
    seed_org(&pool, "sec_org2", "Sec Org 2", "sec-org-2", "sec_owner2").await;

    let c_owner1 = seed_member_session(&pool, "sec_owner1", "sec_org1", "owner", &[]).await;
    let c_member1 = seed_member_session(&pool, "sec_member1", "sec_org1", "member", &[]).await;
    let c_owner2 = seed_member_session(&pool, "sec_owner2", "sec_org2", "owner", &[]).await;

    // Configure panel IP in webServerSettings so banIp refuses banning panel IP
    sqlx::query(
        r#"INSERT INTO "webServerSettings" ("id", "serverIp") VALUES ('wss_sec_1', '198.51.100.250')"#,
    )
    .execute(&pool)
    .await
    .expect("seed webServerSettings");

    // Generate client SSH key & spawn mock SSH server
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let client_key = russh::keys::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("generate client key");
    let client_pub = client_key.public_key().clone();
    let client_priv_pem = client_key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("export priv pem")
        .to_string();
    let client_pub_openssh = client_pub.to_openssh().expect("export pub openssh");
    let encrypted_key = services
        .cipher
        .encrypt(&client_priv_pem)
        .expect("encrypt ssh key");

    let (ssh_port, ssh_cmds, ssh_handle) = spawn_security_ssh_server(client_pub).await;
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"INSERT INTO "ssh-key" ("sshKeyId", "privateKey", "publicKey", "name", "organizationId", "createdAt")
           VALUES ('sec_key1', $1, $2, 'sec-key', 'sec_org1', $3)"#,
    )
    .bind(&encrypted_key)
    .bind(&client_pub_openssh)
    .bind(&now_str)
    .execute(&pool)
    .await
    .expect("seed ssh key");

    sqlx::query(
        r#"INSERT INTO "server" (
               "serverId", "name", "ipAddress", "port", "username", "appName",
               "organizationId", "sshKeyId", "createdAt", "serverType"
           )
           VALUES ('sec_srv1', 'Sec Server 1', '127.0.0.1', $1, 'root', 'srv-sec-1', 'sec_org1', 'sec_key1', $2, 'deploy')"#,
    )
    .bind(i32::from(ssh_port))
    .bind(&now_str)
    .execute(&pool)
    .await
    .expect("seed server");

    // 1. RBAC & cross-org isolation BEFORE any SSH command runs
    for proc in [
        "serverSecurity.fail2banStatus",
        "serverSecurity.exposedPorts",
        "serverSecurity.sshSecurity",
        "serverSecurity.pendingUpdates",
        "serverSecurity.activity",
    ] {
        let m_res = trpc_query(&addr, proc, Some(json!({ "serverId": "sec_srv1" })), Some(&c_member1)).await;
        assert_eq!(m_res.trpc_error_code(), "FORBIDDEN", "{proc} must forbid member");

        let x_res = trpc_query(&addr, proc, Some(json!({ "serverId": "sec_srv1" })), Some(&c_owner2)).await;
        assert_eq!(x_res.trpc_error_code(), "FORBIDDEN", "{proc} must forbid cross-org owner");
    }
    let m_ban = trpc_mutate(
        &addr,
        "serverSecurity.banIp",
        Some(json!({ "serverId": "sec_srv1", "ip": "203.0.113.99" })),
        Some(&c_member1),
    )
    .await;
    assert_eq!(m_ban.trpc_error_code(), "FORBIDDEN");
    let x_ban = trpc_mutate(
        &addr,
        "serverSecurity.banIp",
        Some(json!({ "serverId": "sec_srv1", "ip": "203.0.113.99" })),
        Some(&c_owner2),
    )
    .await;
    assert_eq!(x_ban.trpc_error_code(), "FORBIDDEN");
    assert!(ssh_cmds.lock().unwrap().is_empty(), "no SSH command must run for unauthorized callers");

    // 2. Strict input validation BEFORE any SSH command runs
    for bad_ip in ["10.0.0.0/24", "1.2.3.4; id", "999.0.0.1", ""] {
        let res = trpc_mutate(
            &addr,
            "serverSecurity.banIp",
            Some(json!({ "serverId": "sec_srv1", "ip": bad_ip })),
            Some(&c_owner1),
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "banIp must reject {bad_ip:?}");
    }
    for bad_jail in ["-bad", "sshd;id", "foo/bar", ""] {
        let res = trpc_mutate(
            &addr,
            "serverSecurity.unbanIp",
            Some(json!({ "serverId": "sec_srv1", "jail": bad_jail, "ip": "203.0.113.5" })),
            Some(&c_owner1),
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "unbanIp must reject jail {bad_jail:?}");
    }
    for bad_cfg in [
        json!({ "serverId": "sec_srv1", "bantime": 10, "findtime": 600, "maxretry": 5, "ignoreip": [] }),
        json!({ "serverId": "sec_srv1", "bantime": -2, "findtime": 600, "maxretry": 5, "ignoreip": [] }),
        json!({ "serverId": "sec_srv1", "bantime": 3600, "findtime": 10, "maxretry": 5, "ignoreip": [] }),
        json!({ "serverId": "sec_srv1", "bantime": 3600, "findtime": 600, "maxretry": 0, "ignoreip": [] }),
        json!({ "serverId": "sec_srv1", "bantime": 3600, "findtime": 600, "maxretry": 101, "ignoreip": [] }),
        json!({ "serverId": "sec_srv1", "bantime": 3600, "findtime": 600, "maxretry": 5, "ignoreip": ["1.2.3.4;id"] }),
    ] {
        let res = trpc_mutate(&addr, "serverSecurity.configureFail2ban", Some(bad_cfg), Some(&c_owner1)).await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST");
    }
    for bad_term in ["-t pts/0", "pts/0;id", "tty", "foo"] {
        let res = trpc_mutate(
            &addr,
            "serverSecurity.disconnectSession",
            Some(json!({ "serverId": "sec_srv1", "terminal": bad_term })),
            Some(&c_owner1),
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "disconnectSession must reject {bad_term:?}");
    }

    // Panel IP cannot be banned
    let panel_ban = trpc_mutate(
        &addr,
        "serverSecurity.banIp",
        Some(json!({ "serverId": "sec_srv1", "ip": "198.51.100.250" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(panel_ban.trpc_error_code(), "BAD_REQUEST");
    assert!(ssh_cmds.lock().unwrap().is_empty(), "no SSH command must run for invalid inputs");

    // 3. Sensitive verification gate on updateSshSettings & removeAuthorizedKey
    sqlx::query(
        r#"UPDATE "organization" SET "require_sensitive_action_verification" = true WHERE "id" = 'sec_org1'"#,
    )
    .execute(&pool)
    .await
    .expect("enable sensitive verification");
    sqlx::query(
        r#"UPDATE "session" SET "created_at" = now() - interval '1 hour', "sensitive_verified_at" = NULL WHERE "user_id" = 'sec_owner1'"#,
    )
    .execute(&pool)
    .await
    .expect("expire session sensitive verification window");

    let unverified_ssh = trpc_mutate(
        &addr,
        "serverSecurity.updateSshSettings",
        Some(json!({
            "serverId": "sec_srv1",
            "passwordAuthentication": false,
            "permitRootLogin": "prohibit-password",
            "maxAuthTries": 4
        })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(unverified_ssh.trpc_error_code(), "FORBIDDEN");

    let unverified_rm = trpc_mutate(
        &addr,
        "serverSecurity.removeAuthorizedKey",
        Some(json!({
            "serverId": "sec_srv1",
            "fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(unverified_rm.trpc_error_code(), "FORBIDDEN");

    // Verify sensitive action via password
    let verify = trpc_mutate(
        &addr,
        "sensitiveAction.verifyPassword",
        Some(json!({ "password": TEST_PASS })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(verify.status, 200);

    // Invalid inputs on verified sensitive mutations
    for bad_fp in ["SHA256:short", "../../etc/passwd", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA;"] {
        let res = trpc_mutate(
            &addr,
            "serverSecurity.removeAuthorizedKey",
            Some(json!({ "serverId": "sec_srv1", "fingerprint": bad_fp })),
            Some(&c_owner1),
        )
        .await;
        assert_eq!(res.trpc_error_code(), "BAD_REQUEST", "removeAuthorizedKey must reject {bad_fp:?}");
    }
    let bad_port = trpc_mutate(
        &addr,
        "serverSecurity.updateSshSettings",
        Some(json!({
            "serverId": "sec_srv1",
            "passwordAuthentication": false,
            "permitRootLogin": "prohibit-password",
            "maxAuthTries": 4,
            "port": 70000
        })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(bad_port.trpc_error_code(), "BAD_REQUEST");

    let root_no = trpc_mutate(
        &addr,
        "serverSecurity.updateSshSettings",
        Some(json!({
            "serverId": "sec_srv1",
            "passwordAuthentication": false,
            "permitRootLogin": "no",
            "maxAuthTries": 4
        })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(root_no.trpc_error_code(), "BAD_REQUEST");

    // 4. Exercise all 12 procedures against mock russh server
    let f2b = trpc_query(&addr, "serverSecurity.fail2banStatus", Some(json!({ "serverId": "sec_srv1" })), Some(&c_owner1)).await;
    assert_eq!(f2b.status, 200, "{}", f2b.text());
    let f2b_d = f2b.trpc_data();
    assert_eq!(f2b_d["installed"], true);
    assert_eq!(f2b_d["active"], true);
    assert_eq!(f2b_d["managedByDokploy"], true);
    assert_eq!(f2b_d["config"]["bantime"], 7200);
    assert_eq!(f2b_d["jails"].as_array().unwrap().len(), 2);
    assert_eq!(f2b_d["bans"].as_array().unwrap().len(), 3);
    assert_eq!(f2b_d["panelIps"], json!(["198.51.100.250"]));

    let cfg = trpc_mutate(
        &addr,
        "serverSecurity.configureFail2ban",
        Some(json!({ "serverId": "sec_srv1", "bantime": -1, "findtime": 600, "maxretry": 5, "ignoreip": ["10.0.0.0/8"] })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(cfg.status, 200, "{}", cfg.text());
    assert_eq!(cfg.trpc_data(), true);

    let enabled = trpc_mutate(
        &addr,
        "serverSecurity.setFail2banEnabled",
        Some(json!({ "serverId": "sec_srv1", "enabled": false })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(enabled.status, 200, "{}", enabled.text());

    let ban = trpc_mutate(
        &addr,
        "serverSecurity.banIp",
        Some(json!({ "serverId": "sec_srv1", "ip": "203.0.113.99" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(ban.status, 200, "{}", ban.text());

    let unban = trpc_mutate(
        &addr,
        "serverSecurity.unbanIp",
        Some(json!({ "serverId": "sec_srv1", "jail": "sshd", "ip": "203.0.113.5" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(unban.status, 200, "{}", unban.text());

    let ports = trpc_query(&addr, "serverSecurity.exposedPorts", Some(json!({ "serverId": "sec_srv1" })), Some(&c_owner1)).await;
    assert_eq!(ports.status, 200, "{}", ports.text());
    let ports_d = ports.trpc_data();
    assert_eq!(ports_d["ufw"]["installed"], true);
    assert_eq!(ports_d["ufw"]["active"], true);
    assert_eq!(ports_d["ufw"]["defaultIncoming"], "deny");
    let port_nums: Vec<i64> = ports_d["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["port"].as_i64().unwrap())
        .collect();
    assert!(port_nums.contains(&22));
    assert!(port_nums.contains(&5432));
    assert!(!port_nums.contains(&6379), "loopback port must be excluded");

    let ssh_sec = trpc_query(&addr, "serverSecurity.sshSecurity", Some(json!({ "serverId": "sec_srv1" })), Some(&c_owner1)).await;
    assert_eq!(ssh_sec.status, 200, "{}", ssh_sec.text());
    let ssh_sec_d = ssh_sec.trpc_data();
    assert_eq!(ssh_sec_d["username"], "root");
    assert_eq!(ssh_sec_d["port"], 22);
    assert_eq!(ssh_sec_d["managedByDokploy"], true);
    assert_eq!(ssh_sec_d["authorizedKeys"].as_array().unwrap().len(), 2);
    assert!(!ssh_sec.text().contains("privateKey"));
    assert!(!ssh_sec.text().contains("enc:v1:"));

    let upd_ssh = trpc_mutate(
        &addr,
        "serverSecurity.updateSshSettings",
        Some(json!({
            "serverId": "sec_srv1",
            "passwordAuthentication": false,
            "permitRootLogin": "prohibit-password",
            "maxAuthTries": 3
        })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(upd_ssh.status, 200, "{}", upd_ssh.text());

    let rm_key = trpc_mutate(
        &addr,
        "serverSecurity.removeAuthorizedKey",
        Some(json!({
            "serverId": "sec_srv1",
            "fingerprint": "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(rm_key.status, 200, "{}", rm_key.text());

    let updates = trpc_query(&addr, "serverSecurity.pendingUpdates", Some(json!({ "serverId": "sec_srv1" })), Some(&c_owner1)).await;
    assert_eq!(updates.status, 200, "{}", updates.text());
    let upd_d = updates.trpc_data();
    assert_eq!(upd_d["supported"], true);
    assert_eq!(upd_d["rebootRequired"], true);
    assert_eq!(upd_d["pendingSecurityUpdates"], json!(["openssl", "openssh-server"]));
    assert_eq!(upd_d["rebootRequiredBy"], json!(["linux-image-6.8"]));

    let disc = trpc_mutate(
        &addr,
        "serverSecurity.disconnectSession",
        Some(json!({ "serverId": "sec_srv1", "terminal": "pts/0", "banIp": "203.0.113.10" })),
        Some(&c_owner1),
    )
    .await;
    assert_eq!(disc.status, 200, "{}", disc.text());

    let act = trpc_query(&addr, "serverSecurity.activity", Some(json!({ "serverId": "sec_srv1" })), Some(&c_owner1)).await;
    assert_eq!(act.status, 200, "{}", act.text());
    let act_d = act.trpc_data();
    assert_eq!(act_d["activeSessions"].as_array().unwrap().len(), 1);
    assert_eq!(act_d["recentLogins"].as_array().unwrap().len(), 1);
    assert_eq!(act_d["failedLogins"].as_array().unwrap().len(), 1);
    assert_eq!(act_d["failedLoginsTotal"], 12);
    assert_eq!(act_d["failedLoginsUniqueIps"], 1);
    assert_eq!(act_d["failedLoginsWindow"], "24h");

    // Verify shell-quoted arguments in recorded commands
    let cmds = ssh_cmds.lock().unwrap().join("\n");
    assert!(cmds.contains("banip '203.0.113.99'"), "expected quoted banip");
    assert!(cmds.contains("set 'sshd' unbanip '203.0.113.5'"), "expected quoted unbanip");
    assert!(cmds.contains("pkill -KILL -t 'pts/0'"), "expected quoted terminal");

    ssh_handle.abort();
    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn settings_batch1_status_rbac_redaction_and_traefik_confinement() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) if !v.is_empty() => v,
        _ => {
            eprintln!("skipping settings_batch1_status_rbac_redaction_and_traefik_confinement: TEST_DATABASE_URL not set");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone()).await;

    // 1. Public flags & health before any owner exists.
    let health = trpc_query(&addr, "settings.health", None, None).await;
    assert_eq!(health.status, 200, "{}", health.text());
    assert_eq!(health.trpc_data(), json!({ "status": "ok" }));

    let is_cloud = trpc_query(&addr, "settings.isCloud", None, None).await;
    assert_eq!(is_cloud.status, 200, "{}", is_cloud.text());
    assert_eq!(is_cloud.trpc_data(), json!(false));

    let demo = trpc_query(&addr, "settings.demo", None, None).await;
    assert_eq!(demo.status, 200, "{}", demo.text());
    assert_eq!(demo.trpc_data(), json!(false));

    let posthog = trpc_query(&addr, "settings.getPostHogConfig", None, None).await;
    assert_eq!(posthog.status, 200, "{}", posthog.text());
    assert!(posthog.trpc_data().is_null());

    let admin_present_before = trpc_query(&addr, "settings.isAdminPresent", None, None).await;
    assert_eq!(admin_present_before.status, 200, "{}", admin_present_before.text());
    assert_eq!(admin_present_before.trpc_data(), json!(false));

    // Seed org, owner, plain member, and member with traefikFiles read permission.
    seed_user(&pool, "set_owner", "set-owner@example.com").await;
    seed_user(&pool, "set_member", "set-member@example.com").await;
    seed_user(&pool, "set_traefik_member", "set-traefik@example.com").await;
    seed_org(&pool, "set_org", "Settings Org", "settings-org", "set_owner").await;

    let c_owner = seed_member_session(&pool, "set_owner", "set_org", "owner", &[]).await;
    let c_member = seed_member_session(&pool, "set_member", "set_org", "member", &[]).await;
    let c_traefik =
        seed_member_session(&pool, "set_traefik_member", "set_org", "member", &[]).await;
    sqlx::query(r#"UPDATE "member" SET "canAccessToTraefikFiles" = true WHERE "user_id" = 'set_traefik_member'"#)
        .execute(&pool)
        .await
        .expect("grant traefikFiles");

    // Seed project so isUserSubscribed must STILL be false for self-hosted OSS.
    seed_project_env(&pool, "set_org", "set_proj", "Proj", "set_env", "prod").await;

    let admin_present_after = trpc_query(&addr, "settings.isAdminPresent", None, None).await;
    assert_eq!(admin_present_after.status, 200);
    assert_eq!(admin_present_after.trpc_data(), json!(true));

    // Seed webServerSettings with sensitive values that must never leak.
    sqlx::query(r#"DELETE FROM "webServerSettings""#)
        .execute(&pool)
        .await
        .expect("clear default webServerSettings");
    sqlx::query(
        r#"INSERT INTO "webServerSettings" (
               "id", "serverIp", "host", "https", "certificateType",
               "sshPrivateKey", "agentConfig", "enableDockerCleanup", "logCleanupCron"
           ) VALUES (
               'ws_1', '203.0.113.42', 'panel.example.com', true, 'letsencrypt',
               'enc:v1:super-secret-ssh-ciphertext',
               '{"token":"super-secret-agent-token","interval":60,"retentionDays":30,"thresholds":{"cpu":0,"memory":0}}'::jsonb,
               true, '0 0 * * *'
           )"#,
    )
    .execute(&pool)
    .await
    .expect("seed webServerSettings");

    // 2. Protected & self-hosted endpoints.
    let unauth = trpc_query(&addr, "settings.getWebServerSettings", None, None).await;
    assert_eq!(unauth.trpc_error_code(), "UNAUTHORIZED");

    let subscribed = trpc_query(&addr, "settings.isUserSubscribed", None, Some(&c_owner)).await;
    assert_eq!(subscribed.status, 200, "{}", subscribed.text());
    assert_eq!(subscribed.trpc_data(), json!(false));

    let version = trpc_query(&addr, "settings.getDokployVersion", None, Some(&c_owner)).await;
    assert_eq!(version.status, 200, "{}", version.text());
    assert!(!version.trpc_data().as_str().unwrap_or_default().is_empty());

    let release_tag = trpc_query(&addr, "settings.getReleaseTag", None, Some(&c_owner)).await;
    assert_eq!(release_tag.status, 200, "{}", release_tag.text());
    assert!(!release_tag.trpc_data().as_str().unwrap_or_default().is_empty());

    let update_data = trpc_mutate(&addr, "settings.getUpdateData", None, Some(&c_owner)).await;
    assert_eq!(update_data.status, 200, "{}", update_data.text());
    assert_eq!(update_data.trpc_data()["updateAvailable"], json!(false));

    let cloud_ips = trpc_query(&addr, "settings.getDokployCloudIps", None, Some(&c_owner)).await;
    assert_eq!(cloud_ips.status, 200, "{}", cloud_ips.text());
    assert_eq!(cloud_ips.trpc_data(), json!([]));

    let ip = trpc_query(&addr, "settings.getIp", None, Some(&c_owner)).await;
    assert_eq!(ip.status, 200, "{}", ip.text());
    assert_eq!(ip.trpc_data(), json!("203.0.113.42"));

    let log_status = trpc_query(&addr, "settings.getLogCleanupStatus", None, Some(&c_owner)).await;
    assert_eq!(log_status.status, 200, "{}", log_status.text());
    assert_eq!(log_status.trpc_data()["cronExpression"], json!("0 0 * * *"));

    // 3. getWebServerSettings redaction.
    let ws = trpc_query(&addr, "settings.getWebServerSettings", None, Some(&c_owner)).await;
    assert_eq!(ws.status, 200, "{}", ws.text());
    let ws_raw = ws.text();
    for forbidden in [
        "sshPrivateKey",
        "agentConfig",
        "enc:v1:",
        "super-secret-ssh-ciphertext",
        "super-secret-agent-token",
    ] {
        assert!(!ws_raw.contains(forbidden), "leaked secret field/value {forbidden} in {ws_raw}");
    }
    let ws_d = ws.trpc_data();
    assert_eq!(ws_d["serverIp"], json!("203.0.113.42"));
    assert_eq!(ws_d["host"], json!("panel.example.com"));

    // 4. Prepare local traefik files + an outside secret + symlink escape.
    let traefik_dir = services.paths.traefik_path();
    let dynamic_dir = services.paths.dynamic_traefik_path();
    std::fs::create_dir_all(&dynamic_dir).expect("mkdir dynamic");
    let main_yml = traefik_dir.join("traefik.yml");
    let app_yml = dynamic_dir.join("app.yml");
    let dokploy_yml = dynamic_dir.join("dokploy.yml");
    let mw_yml = dynamic_dir.join("middlewares.yml");
    std::fs::write(&main_yml, "accessLog:\n  filePath: /etc/dokploy/traefik/dynamic/access.log\n").expect("write traefik.yml");
    std::fs::write(&app_yml, "http:\n  routers: {}\n").expect("write app.yml");
    std::fs::write(&dokploy_yml, "http:\n  services: {}\n").expect("write dokploy.yml");
    std::fs::write(&mw_yml, "http:\n  middlewares: {}\n").expect("write middlewares.yml");
    let outside_secret = services.paths.base_path.join("outside-secret.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE").expect("write outside secret");
    let symlink_path = dynamic_dir.join("escape.yml");
    let _ = std::fs::remove_file(&symlink_path);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, &symlink_path).expect("create symlink");

    // haveActivateRequests sees accessLog.filePath.
    let active_req = trpc_query(&addr, "settings.haveActivateRequests", None, Some(&c_owner)).await;
    assert_eq!(active_req.status, 200, "{}", active_req.text());
    assert_eq!(active_req.trpc_data(), json!(true));

    // Owner can read Traefik configs.
    let main_cfg = trpc_query(&addr, "settings.readTraefikConfig", None, Some(&c_owner)).await;
    assert_eq!(main_cfg.status, 200, "{}", main_cfg.text());
    assert!(main_cfg.trpc_data().as_str().unwrap().contains("accessLog"));

    let ws_cfg = trpc_query(&addr, "settings.readWebServerTraefikConfig", None, Some(&c_owner)).await;
    assert_eq!(ws_cfg.status, 200, "{}", ws_cfg.text());
    assert!(ws_cfg.trpc_data().as_str().unwrap().contains("services"));

    let mw_cfg = trpc_query(&addr, "settings.readMiddlewareTraefikConfig", None, Some(&c_owner)).await;
    assert_eq!(mw_cfg.status, 200, "{}", mw_cfg.text());
    assert!(mw_cfg.trpc_data().as_str().unwrap().contains("middlewares"));

    // Valid readTraefikFile and readDirectories succeed for owner & traefik member.
    let dirs = trpc_query(&addr, "settings.readDirectories", None, Some(&c_traefik)).await;
    assert_eq!(dirs.status, 200, "{}", dirs.text());
    assert!(dirs.trpc_data().is_array());

    let valid_file = trpc_query(
        &addr,
        "settings.readTraefikFile",
        Some(json!({ "path": "dynamic/app.yml" })),
        Some(&c_traefik),
    )
    .await;
    assert_eq!(valid_file.status, 200, "{}", valid_file.text());
    assert!(valid_file.trpc_data().as_str().unwrap().contains("routers"));

    // 5. Path traversal, encoded traversal, NUL byte, absolute escape, and symlink escape MUST fail.
    for bad_path in [
        "../outside-secret.txt",
        "../../etc/passwd",
        "%2e%2e/outside-secret.txt",
        "%2e./outside-secret.txt",
        ".%2e/outside-secret.txt",
        "dynamic/..%2f..%2foutside-secret.txt",
        "dynamic/app.yml\0.txt",
        "/etc/passwd",
        "dynamic/escape.yml",
    ] {
        let res = trpc_query(
            &addr,
            "settings.readTraefikFile",
            Some(json!({ "path": bad_path })),
            Some(&c_owner),
        )
        .await;
        assert_ne!(res.status, 200, "expected rejection for path {bad_path:?}, got {}", res.text());
        assert!(
            !res.text().contains("TOP_SECRET_OUTSIDE"),
            "leaked outside secret for path {bad_path:?}"
        );
    }

    // 6. RBAC denials for member without traefikFiles and for non-admin on admin endpoints.
    let m_file = trpc_query(
        &addr,
        "settings.readTraefikFile",
        Some(json!({ "path": "dynamic/app.yml" })),
        Some(&c_member),
    )
    .await;
    assert_eq!(m_file.trpc_error_code(), "FORBIDDEN");

    let m_dirs = trpc_query(&addr, "settings.readDirectories", None, Some(&c_member)).await;
    assert_eq!(m_dirs.trpc_error_code(), "FORBIDDEN");

    for admin_proc in [
        "settings.readTraefikConfig",
        "settings.readWebServerTraefikConfig",
        "settings.readMiddlewareTraefikConfig",
        "settings.getDokployCloudIps",
        "settings.getPanelPortStatus",
        "settings.certificateConflicts",
    ] {
        let res = trpc_query(&addr, admin_proc, None, Some(&c_traefik)).await;
        assert_eq!(
            res.trpc_error_code(),
            "FORBIDDEN",
            "expected FORBIDDEN for member on {admin_proc}"
        );
    }

    let m_clean_q = trpc_mutate(&addr, "settings.cleanAllDeploymentQueue", None, Some(&c_member)).await;
    assert_eq!(m_clean_q.trpc_error_code(), "FORBIDDEN");

    let m_clean_ssh = trpc_mutate(&addr, "settings.cleanSSHPrivateKey", None, Some(&c_member)).await;
    assert_eq!(m_clean_ssh.trpc_error_code(), "FORBIDDEN");

    // 7. cleanAllDeploymentQueue & cleanSSHPrivateKey succeed for owner.
    let clean_q = trpc_mutate(&addr, "settings.cleanAllDeploymentQueue", None, Some(&c_owner)).await;
    assert_eq!(clean_q.status, 200, "{}", clean_q.text());
    assert_eq!(clean_q.trpc_data(), json!(true));

    let clean_ssh = trpc_mutate(&addr, "settings.cleanSSHPrivateKey", None, Some(&c_owner)).await;
    assert_eq!(clean_ssh.status, 200, "{}", clean_ssh.text());
    assert_eq!(clean_ssh.trpc_data(), json!(true));
    let remaining_key: Option<String> =
        sqlx::query_scalar(r#"SELECT "sshPrivateKey" FROM "webServerSettings" WHERE "id" = 'ws_1'"#)
            .fetch_one(&pool)
            .await
            .expect("query sshPrivateKey");
    assert!(remaining_key.is_none(), "expected sshPrivateKey to be cleared");

    // 8. Verify excluded procedures are NOT registered (501).
    for excluded in [
        "settings.updateEnforceSSO",
        "settings.updateRemoteServersOnly",
        "settings.pullUpdateImage",
        "settings.getOpenApiDocument",
    ] {
        let res = trpc_query(&addr, excluded, None, Some(&c_owner)).await;
        assert_eq!(res.status, 501, "expected 501 for excluded {excluded}, got {} {}", res.status, res.text());
    }

    // Cleanup temp traefik test files.
    let _ = std::fs::remove_dir_all(&services.paths.base_path);

    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
