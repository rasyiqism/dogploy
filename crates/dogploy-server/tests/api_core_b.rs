use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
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

const TEST_SECRET: &str = "api-core-b-test-secret-do-not-use-in-production-0123456789abcdef";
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
    let db_name = format!("dogploy_api_b_{}_{}", std::process::id(), nanos);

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
        BasePaths::new("/tmp/dogploy-api-b-test"),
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
    cookie: &str,
) -> RawResponse {
    let mut target = format!("/api/trpc/{path}");
    if let Some(inp) = input {
        let encoded = urlencoding::encode(&json!({ "json": inp }).to_string()).into_owned();
        target.push_str(&format!("?input={encoded}"));
    }
    send_raw(addr, "GET", &target, &[("Cookie", cookie)], "").await
}

async fn trpc_mutation(addr: &str, path: &str, input: Value, cookie: &str) -> RawResponse {
    let body = json!({ "json": input }).to_string();
    send_raw(
        addr,
        "POST",
        &format!("/api/trpc/{path}"),
        &[("Content-Type", "application/json"), ("Cookie", cookie)],
        &body,
    )
    .await
}

fn cookie_header(token: &str) -> String {
    let signed = sign_session_token(token, TEST_SECRET);
    let encoded = urlencoding::encode(&signed);
    format!("{SESSION_COOKIE_NAME}={encoded}")
}

struct SeededUser {
    session_id: String,
    cookie: String,
}

async fn seed_user_row(pool: &PgPool, user_id: &str, email: &str) {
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

async fn seed_member_session(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    role: &str,
    sensitive_verified_minutes_ago: i64,
) -> SeededUser {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
        VALUES ($1, $2, $3, $4, $5, true)
        "#,
    )
    .bind(format!("mem_{user_id}_{org_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed member");

    let token = format!("tok_{user_id}_{}", URL_SAFE_NO_PAD.encode(user_id.as_bytes()));
    let session_id = format!("sess_{user_id}");
    let session_created = now - Duration::minutes(sensitive_verified_minutes_ago);
    let expires = now + Duration::hours(2);
    sqlx::query(
        r#"
        INSERT INTO "session" (
            "id", "expires_at", "token", "created_at", "updated_at",
            "user_id", "active_organization_id", "sensitive_verified_at"
        )
        VALUES ($1, $2, $3, $4, $4, $5, $6, $4)
        "#,
    )
    .bind(&session_id)
    .bind(expires)
    .bind(&token)
    .bind(session_created)
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("seed session");

    SeededUser {
        session_id,
        cookie: cookie_header(&token),
    }
}

async fn seed_user(
    pool: &PgPool,
    user_id: &str,
    email: &str,
    org_id: &str,
    role: &str,
    sensitive_verified_minutes_ago: i64,
) -> SeededUser {
    seed_user_row(pool, user_id, email).await;
    seed_member_session(pool, user_id, org_id, role, sensitive_verified_minutes_ago).await
}

async fn seed_org(pool: &PgPool, org_id: &str, name: &str, owner_id: &str) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
        VALUES ($1, $2, $1, $3, $4)
        "#,
    )
    .bind(org_id)
    .bind(name)
    .bind(now)
    .bind(owner_id)
    .execute(pool)
    .await
    .expect("seed org");
}

async fn seed_server(pool: &PgPool, server_id: &str, org_id: &str, name: &str) {
    sqlx::query(
        r#"
        INSERT INTO "server" ("serverId", "name", "ipAddress", "port", "username", "appName", "createdAt", "organizationId")
        VALUES ($1, $2, '10.0.0.2', 22, 'root', $1, $3, $4)
        "#,
    )
    .bind(server_id)
    .bind(name)
    .bind(Utc::now().to_rfc3339())
    .bind(org_id)
    .execute(pool)
    .await
    .expect("seed server");
}

#[allow(clippy::too_many_arguments)]
async fn seed_application(
    pool: &PgPool,
    app_id: &str,
    name: &str,
    app_name: &str,
    env_id: &str,
    status: &str,
    assigned_to: &str,
    server_id: Option<&str>,
) {
    sqlx::query(
        r#"
        INSERT INTO "application" (
            "applicationId", "name", "appName", "createdAt", "environmentId",
            "applicationStatus", "assignedTo", "serverId"
        )
        VALUES ($1, $2, $3, $4, $5, $6::"applicationStatus", $7, $8)
        "#,
    )
    .bind(app_id)
    .bind(name)
    .bind(app_name)
    .bind(Utc::now().to_rfc3339())
    .bind(env_id)
    .bind(status)
    .bind(assigned_to)
    .bind(server_id)
    .execute(pool)
    .await
    .expect("seed application");
}

async fn seed_postgres(
    pool: &PgPool,
    pg_id: &str,
    name: &str,
    app_name: &str,
    env_id: &str,
    status: &str,
    assigned_to: &str,
) {
    sqlx::query(
        r#"
        INSERT INTO "postgres" (
            "postgresId", "name", "appName", "databaseName", "databaseUser", "databasePassword",
            "dockerImage", "createdAt", "environmentId", "applicationStatus", "assignedTo"
        )
        VALUES ($1, $2, $3, 'appdb', 'appuser', 'secretpw', 'postgres:16-alpine', $4, $5, $6::"applicationStatus", $7)
        "#,
    )
    .bind(pg_id)
    .bind(name)
    .bind(app_name)
    .bind(Utc::now().to_rfc3339())
    .bind(env_id)
    .bind(status)
    .bind(assigned_to)
    .execute(pool)
    .await
    .expect("seed postgres");
}

#[tokio::test]
async fn project_environment_tag_and_ssh_key_end_to_end() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(url) => url,
        Err(_) => {
            eprintln!("skipping api_core_b test: TEST_DATABASE_URL not set");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone()).await;

    // Seed Org A (owner + restricted member) and Org B (owner).
    seed_user_row(&pool, "user_a_owner", "owner-a@example.com").await;
    seed_user_row(&pool, "user_b_owner", "owner-b@example.com").await;
    seed_org(&pool, "org_a", "Org Alpha", "user_a_owner").await;
    seed_org(&pool, "org_b", "Org Beta", "user_b_owner").await;

    let owner_a = seed_member_session(&pool, "user_a_owner", "org_a", "owner", 0).await;
    let member_a = seed_user(
        &pool,
        "user_a_member",
        "member-a@example.com",
        "org_a",
        "member",
        0,
    )
    .await;
    let owner_b = seed_member_session(&pool, "user_b_owner", "org_b", "owner", 0).await;
    let _ = (&owner_a.session_id, &member_a.session_id, &owner_b.session_id);

    seed_server(&pool, "srv_a", "org_a", "node-a").await;

    // =========================================================================
    // 1. PROJECT ROUTER (13 procedures)
    // =========================================================================

    // onboardingStatus before creating any project
    let res = trpc_query(&addr, "project.onboardingStatus", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200, "{}", res.text());
    let ob = res.trpc_data();
    assert_eq!(ob["projectCount"], 0);
    assert_eq!(ob["shouldShowOnboarding"], true);
    assert_eq!(ob["requiresPlan"], false);

    // saveOnboardingStep + completeOnboarding
    let res = trpc_mutation(
        &addr,
        "project.saveOnboardingStep",
        json!({ "step": "create-project" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["ok"], true);

    let res = trpc_query(&addr, "project.onboardingStatus", None, &owner_a.cookie).await;
    assert_eq!(res.trpc_data()["onboardingStep"], "create-project");

    let res = trpc_mutation(
        &addr,
        "project.completeOnboarding",
        json!({}),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let res = trpc_query(&addr, "project.onboardingStatus", None, &owner_a.cookie).await;
    assert_eq!(res.trpc_data()["shouldShowOnboarding"], false);

    // project.create auto-creates default "production" environment and encrypts env
    let res = trpc_mutation(
        &addr,
        "project.create",
        json!({
            "name": "Alpha Web",
            "description": "Primary 100% workload",
            "env": "API_KEY=super-secret-value"
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let created_a = res.trpc_data();
    let proj_a_id = created_a["project"]["projectId"].as_str().expect("proj id").to_owned();
    let prod_env_a_id = created_a["environment"]["environmentId"]
        .as_str()
        .expect("env id")
        .to_owned();
    assert_eq!(created_a["environment"]["name"], "production");
    assert_eq!(created_a["environment"]["isDefault"], true);
    assert_eq!(created_a["environment"]["projectId"], proj_a_id);
    assert_eq!(created_a["project"]["env"], "API_KEY=super-secret-value");

    // Verify encrypted at rest in Postgres
    let stored_env: String =
        sqlx::query_scalar(r#"SELECT "env" FROM "project" WHERE "projectId" = $1"#)
            .bind(&proj_a_id)
            .fetch_one(&pool)
            .await
            .expect("fetch project env");
    assert!(
        stored_env.starts_with(ENCRYPTION_PREFIX),
        "expected encrypted project.env, got {stored_env}"
    );
    assert!(!stored_env.contains("super-secret-value"));
    assert_eq!(
        services.cipher.decrypt(&stored_env).expect("decrypt"),
        "API_KEY=super-secret-value"
    );

    // Restricted member cannot create projects without canCreateProjects
    let res = trpc_mutation(
        &addr,
        "project.create",
        json!({ "name": "Denied" }),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Seed Org B project
    let res = trpc_mutation(
        &addr,
        "project.create",
        json!({ "name": "Beta Secret", "description": "Org B only", "env": "BETA=1" }),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let proj_b_id = res.trpc_data()["project"]["projectId"]
        .as_str()
        .expect("proj b id")
        .to_owned();
    let prod_env_b_id = res.trpc_data()["environment"]["environmentId"]
        .as_str()
        .expect("env b id")
        .to_owned();

    // Seed services into Org A production environment for homeStats / duplication / remove guard
    seed_application(
        &pool,
        "app_a1",
        "web-frontend",
        "web-frontend-abc123",
        &prod_env_a_id,
        "done",
        "user_a_owner",
        Some("srv_a"),
    )
    .await;
    seed_postgres(
        &pool,
        "pg_a1",
        "main-db",
        "main-db-def456",
        &prod_env_a_id,
        "error",
        "user_a_owner",
    )
    .await;
    sqlx::query(
        r#"
        INSERT INTO "mount" ("mountId", "type", "volumeName", "serviceType", "mountPath", "applicationId")
        VALUES ('mnt_a1', 'volume', 'web-frontend-abc123-data', 'application', '/data', 'app_a1')
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed mount");
    sqlx::query(
        r#"
        INSERT INTO "domain" ("domainId", "host", "https", "port", "path", "domainType", "createdAt", "applicationId", "certificateType", "enabled")
        VALUES ('dom_a1', 'alpha.example.com', true, 3000, '/', 'application', $1, 'app_a1', 'letsencrypt', true)
        "#,
    )
    .bind(Utc::now().to_rfc3339())
    .execute(&pool)
    .await
    .expect("seed domain");
    sqlx::query(
        r#"
        INSERT INTO "port" ("portId", "publishedPort", "publishMode", "targetPort", "protocol", "applicationId")
        VALUES ('prt_a1', 8080, 'host', 3000, 'tcp', 'app_a1')
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed port");
    sqlx::query(
        r#"
        INSERT INTO "redirect" ("redirectId", "regex", "replacement", "permanent", "createdAt", "applicationId")
        VALUES ('red_a1', '^/old', '/new', true, $1, 'app_a1')
        "#,
    )
    .bind(Utc::now().to_rfc3339())
    .execute(&pool)
    .await
    .expect("seed redirect");
    sqlx::query(
        r#"
        INSERT INTO "security" ("securityId", "username", "password", "createdAt", "applicationId")
        VALUES ('sec_a1', 'admin', 'hashed', $1, 'app_a1')
        "#,
    )
    .bind(Utc::now().to_rfc3339())
    .execute(&pool)
    .await
    .expect("seed security");

    // project.one returns nested environments, services (with server.name), decrypted env
    let res = trpc_query(
        &addr,
        "project.one",
        Some(json!({ "projectId": proj_a_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let proj_one = res.trpc_data();
    assert_eq!(proj_one["name"], "Alpha Web");
    assert_eq!(proj_one["env"], "API_KEY=super-secret-value");
    assert_eq!(proj_one["environments"][0]["applications"][0]["server"]["name"], "node-a");

    // Cross-org isolation on project.one / update / remove / duplicate
    let res = trpc_query(
        &addr,
        "project.one",
        Some(json!({ "projectId": proj_b_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");
    assert!(!res.text().contains("Beta Secret"));
    assert!(!res.text().contains("BETA=1"));

    let res = trpc_mutation(
        &addr,
        "project.update",
        json!({ "projectId": proj_b_id, "name": "Hacked" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "project.remove",
        json!({ "projectId": proj_b_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "project.duplicate",
        json!({
            "sourceEnvironmentId": prod_env_b_id,
            "name": "Stolen Copy",
            "includeServices": false
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Restricted member cannot access project.one/all/homeStats/search before assignment
    let res = trpc_query(
        &addr,
        "project.one",
        Some(json!({ "projectId": proj_a_id })),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");
    let res = trpc_query(&addr, "project.all", None, &member_a.cookie).await;
    assert_eq!(res.trpc_data(), json!([]));
    let res = trpc_query(&addr, "project.homeStats", None, &member_a.cookie).await;
    assert_eq!(res.trpc_data()["projects"], 0);
    let res = trpc_query(&addr, "project.allForPermissions", None, &member_a.cookie).await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // project.allForPermissions works for owner
    let res = trpc_query(&addr, "project.allForPermissions", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200, "{}", res.text());
    let tree = res.trpc_data();
    assert_eq!(tree.as_array().unwrap().len(), 1);
    assert_eq!(tree[0]["environments"][0]["applications"][0]["applicationId"], "app_a1");

    // project.homeStats counts accurately for owner
    let res = trpc_query(&addr, "project.homeStats", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200, "{}", res.text());
    let stats = res.trpc_data();
    assert_eq!(stats["projects"], 1);
    assert_eq!(stats["environments"], 1);
    assert_eq!(stats["applications"], 1);
    assert_eq!(stats["databases"], 1);
    assert_eq!(stats["services"], 2);
    assert_eq!(stats["status"]["running"], 1);
    assert_eq!(stats["status"]["error"], 1);
    assert_eq!(stats["status"]["idle"], 0);

    // project.search escapes LIKE wildcards and isolates orgs
    let res = trpc_query(
        &addr,
        "project.search",
        Some(json!({ "q": "100%", "limit": 10, "offset": 0 })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["total"], 1);
    let res = trpc_query(
        &addr,
        "project.search",
        Some(json!({ "q": "Beta" })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_data()["total"], 0);
    let res = trpc_query(
        &addr,
        "project.search",
        Some(json!({ "q": "%" })),
        &owner_a.cookie,
    )
    .await;
    // Literal % matches "Primary 100% workload" only when present; ensure non-wildcard behavior for Org B
    assert_eq!(res.trpc_data()["total"], 1);
    let res = trpc_query(
        &addr,
        "project.search",
        Some(json!({ "q": "%" })),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_data()["total"], 0);

    // project.update (including explicit null description and re-encrypted env)
    let res = trpc_mutation(
        &addr,
        "project.update",
        json!({
            "projectId": proj_a_id,
            "name": "Alpha Web v2",
            "description": null,
            "env": "API_KEY=rotated"
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let updated = res.trpc_data();
    assert_eq!(updated["name"], "Alpha Web v2");
    assert!(updated["description"].is_null());
    assert_eq!(updated["env"], "API_KEY=rotated");

    // project.reassign: member denied; owner moves project + matching-assignee children to member_a
    let res = trpc_mutation(
        &addr,
        "project.reassign",
        json!({
            "userId": "user_a_member",
            "projectIds": [proj_a_id],
            "environmentIds": [],
            "services": []
        }),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "project.reassign",
        json!({
            "userId": "user_a_member",
            "projectIds": [proj_a_id],
            "environmentIds": [],
            "services": []
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let reassigned = res.trpc_data();
    assert_eq!(reassigned["projects"], 1);
    assert_eq!(reassigned["environments"], 1);
    assert_eq!(reassigned["services"], 2);

    // Now member_a can read project.one and sees stats!
    let res = trpc_query(
        &addr,
        "project.one",
        Some(json!({ "projectId": proj_a_id })),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["name"], "Alpha Web v2");

    // project.duplicate (new project with duplicated application + postgres + volume renamed)
    let res = trpc_mutation(
        &addr,
        "project.duplicate",
        json!({
            "sourceEnvironmentId": prod_env_a_id,
            "name": "Alpha Clone",
            "description": "Duplicated",
            "includeServices": true,
            "selectedServices": [
                { "id": "app_a1", "type": "application" },
                { "id": "pg_a1", "type": "postgres" }
            ],
            "duplicateInSameProject": false
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let dup_env = res.trpc_data();
    let dup_proj_id = dup_env["projectId"].as_str().expect("dup proj id").to_owned();
    let dup_env_id = dup_env["environmentId"].as_str().expect("dup env id").to_owned();
    assert_ne!(dup_proj_id, proj_a_id);
    assert_eq!(dup_env["name"], "production");
    assert_eq!(dup_env["isDefault"], true);

    let dup_app_row = sqlx::query(
        r#"SELECT "applicationId", "appName" FROM "application" WHERE "environmentId" = $1"#,
    )
    .bind(&dup_env_id)
    .fetch_one(&pool)
    .await
    .expect("duplicated app");
    let dup_app_id: String = dup_app_row.get("applicationId");
    let dup_app_name: String = dup_app_row.get("appName");
    assert_ne!(dup_app_id, "app_a1");
    assert_ne!(dup_app_name, "web-frontend-abc123");
    let dup_vol: String =
        sqlx::query_scalar(r#"SELECT "volumeName" FROM "mount" WHERE "applicationId" = $1"#)
            .bind(&dup_app_id)
            .fetch_one(&pool)
            .await
            .expect("dup mount");
    assert_eq!(dup_vol, format!("{dup_app_name}-data"));

    // project.duplicate in same project appends "(copy)"
    let res = trpc_mutation(
        &addr,
        "project.duplicate",
        json!({
            "sourceEnvironmentId": dup_env_id,
            "name": "unused",
            "includeServices": true,
            "selectedServices": [{ "id": dup_app_id, "type": "application" }],
            "duplicateInSameProject": true
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let copy_count: i64 = sqlx::query_scalar(
        r#"SELECT count(*) FROM "application" WHERE "environmentId" = $1 AND "name" = 'web-frontend (copy)'"#,
    )
    .bind(&dup_env_id)
    .fetch_one(&pool)
    .await
    .expect("copy count");
    assert_eq!(copy_count, 1);

    // =========================================================================
    // 2. ENVIRONMENT ROUTER (7 procedures)
    // =========================================================================

    // Cannot create env named "production"
    let res = trpc_mutation(
        &addr,
        "environment.create",
        json!({ "name": "production", "projectId": proj_a_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    // Create staging env
    let res = trpc_mutation(
        &addr,
        "environment.create",
        json!({ "name": "staging", "description": "Staging env", "projectId": proj_a_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let staging_id = res.trpc_data()["environmentId"]
        .as_str()
        .expect("staging id")
        .to_owned();
    assert_eq!(res.trpc_data()["isDefault"], false);

    // Cannot delete default production env
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": prod_env_a_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    // Cannot rename default production env
    let res = trpc_mutation(
        &addr,
        "environment.update",
        json!({ "environmentId": prod_env_a_id, "name": "renamed-prod" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    // Update staging env encrypts env at rest
    let res = trpc_mutation(
        &addr,
        "environment.update",
        json!({
            "environmentId": staging_id,
            "name": "staging-eu",
            "description": "EU staging",
            "env": "STAGE_SECRET=eu-only"
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["env"], "STAGE_SECRET=eu-only");
    let raw_stage_env: String =
        sqlx::query_scalar(r#"SELECT "env" FROM "environment" WHERE "environmentId" = $1"#)
            .bind(&staging_id)
            .fetch_one(&pool)
            .await
            .expect("raw stage env");
    assert!(raw_stage_env.starts_with(ENCRYPTION_PREFIX));

    // environment.one & byProjectId + cross-org denial
    let res = trpc_query(
        &addr,
        "environment.one",
        Some(json!({ "environmentId": staging_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["name"], "staging-eu");
    assert_eq!(res.trpc_data()["env"], "STAGE_SECRET=eu-only");

    let res = trpc_query(
        &addr,
        "environment.one",
        Some(json!({ "environmentId": prod_env_b_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_query(
        &addr,
        "environment.byProjectId",
        Some(json!({ "projectId": proj_a_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data().as_array().unwrap().len(), 2);

    let res = trpc_query(
        &addr,
        "environment.byProjectId",
        Some(json!({ "projectId": proj_b_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // environment.duplicate copies env vars
    let res = trpc_mutation(
        &addr,
        "environment.duplicate",
        json!({ "environmentId": staging_id, "name": "staging-us" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let staging_us_id = res.trpc_data()["environmentId"]
        .as_str()
        .expect("staging us id")
        .to_owned();
    assert_eq!(res.trpc_data()["env"], "STAGE_SECRET=eu-only");
    assert_eq!(res.trpc_data()["isDefault"], false);

    // environment.search
    let res = trpc_query(
        &addr,
        "environment.search",
        Some(json!({ "q": "staging", "projectId": proj_a_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["total"], 2);

    // Cannot delete non-default env while it has an active service
    seed_application(
        &pool,
        "app_stage",
        "stage-svc",
        "stage-svc-xyz789",
        &staging_us_id,
        "idle",
        "user_a_owner",
        None,
    )
    .await;
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": staging_us_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    // Delete active service, then remove staging-us succeeds
    sqlx::query(r#"DELETE FROM "application" WHERE "applicationId" = 'app_stage'"#)
        .execute(&pool)
        .await
        .expect("delete stage app");
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": staging_us_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["environmentId"], staging_us_id);

    // =========================================================================
    // 3. TAG ROUTER (8 procedures)
    // =========================================================================

    let res = trpc_mutation(
        &addr,
        "tag.create",
        json!({ "name": "critical", "color": "#ff0000" }),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "tag.create",
        json!({ "name": "critical", "color": "#ff0000" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let tag1_id = res.trpc_data()["tagId"].as_str().expect("tag1").to_owned();

    // Duplicate tag name in same org -> CONFLICT
    let res = trpc_mutation(
        &addr,
        "tag.create",
        json!({ "name": "critical" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "CONFLICT");

    // Same tag name in Org B is allowed!
    let res = trpc_mutation(
        &addr,
        "tag.create",
        json!({ "name": "critical", "color": "#0000ff" }),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let tag_b_id = res.trpc_data()["tagId"].as_str().expect("tag b").to_owned();

    let res = trpc_mutation(
        &addr,
        "tag.create",
        json!({ "name": "frontend", "color": "#00ff00" }),
        &owner_a.cookie,
    )
    .await;
    let tag2_id = res.trpc_data()["tagId"].as_str().expect("tag2").to_owned();

    // tag.all & tag.one (cross-org returns NOT_FOUND)
    let res = trpc_query(&addr, "tag.all", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data().as_array().unwrap().len(), 2);
    assert_eq!(res.trpc_data()[0]["name"], "critical");
    assert_eq!(res.trpc_data()[1]["name"], "frontend");

    let res = trpc_query(
        &addr,
        "tag.one",
        Some(json!({ "tagId": tag_b_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "NOT_FOUND");

    // tag.update
    let res = trpc_mutation(
        &addr,
        "tag.update",
        json!({ "tagId": tag2_id, "name": "web", "color": null }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["name"], "web");
    assert!(res.trpc_data()["color"].is_null());

    // tag.assignToProject + duplicate CONFLICT + cross-org denied
    let res = trpc_mutation(
        &addr,
        "tag.assignToProject",
        json!({ "projectId": proj_a_id, "tagId": tag1_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let res = trpc_mutation(
        &addr,
        "tag.assignToProject",
        json!({ "projectId": proj_a_id, "tagId": tag1_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "CONFLICT");
    let res = trpc_mutation(
        &addr,
        "tag.assignToProject",
        json!({ "projectId": proj_a_id, "tagId": tag_b_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "NOT_FOUND");

    // tag.bulkAssign rejects cross-org tag without wiping existing assignments
    let res = trpc_mutation(
        &addr,
        "tag.bulkAssign",
        json!({ "projectId": proj_a_id, "tagIds": [tag2_id, tag_b_id] }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "NOT_FOUND");
    let still_assigned: i64 =
        sqlx::query_scalar(r#"SELECT count(*) FROM "project_tag" WHERE "projectId" = $1"#)
            .bind(&proj_a_id)
            .fetch_one(&pool)
            .await
            .expect("still assigned");
    assert_eq!(still_assigned, 1);

    // tag.bulkAssign deduplicates & replaces
    let res = trpc_mutation(
        &addr,
        "tag.bulkAssign",
        json!({ "projectId": proj_a_id, "tagIds": [tag1_id, tag2_id, tag2_id] }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let assigned: i64 =
        sqlx::query_scalar(r#"SELECT count(*) FROM "project_tag" WHERE "projectId" = $1"#)
            .bind(&proj_a_id)
            .fetch_one(&pool)
            .await
            .expect("assigned count");
    assert_eq!(assigned, 2);

    // tag.removeFromProject
    let res = trpc_mutation(
        &addr,
        "tag.removeFromProject",
        json!({ "projectId": proj_a_id, "tagId": tag1_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());

    // tag.remove cascades project_tag
    let res = trpc_mutation(
        &addr,
        "tag.remove",
        json!({ "tagId": tag2_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let remaining_links: i64 =
        sqlx::query_scalar(r#"SELECT count(*) FROM "project_tag" WHERE "projectId" = $1"#)
            .bind(&proj_a_id)
            .fetch_one(&pool)
            .await
            .expect("remaining links");
    assert_eq!(remaining_links, 0);

    // =========================================================================
    // 4. SSH KEY ROUTER (7 procedures)
    // =========================================================================

    // Restricted member without canAccessToSSHKeys cannot generate/read/create keys
    let res = trpc_mutation(
        &addr,
        "sshKey.generate",
        json!({ "type": "ed25519" }),
        &member_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Generate Ed25519 keypair
    let res = trpc_mutation(
        &addr,
        "sshKey.generate",
        json!({ "type": "ed25519" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let ed_pair = res.trpc_data();
    let ed_priv = ed_pair["privateKey"].as_str().expect("ed priv").to_owned();
    let ed_pub = ed_pair["publicKey"].as_str().expect("ed pub").to_owned();
    assert!(ed_priv.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(ed_pub.starts_with("ssh-ed25519 "));

    // Generate RSA keypair (spawn_blocking)
    let res = trpc_mutation(
        &addr,
        "sshKey.generate",
        json!({ "type": "rsa" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let rsa_pair = res.trpc_data();
    let rsa_priv = rsa_pair["privateKey"].as_str().expect("rsa priv").to_owned();
    let rsa_pub = rsa_pair["publicKey"].as_str().expect("rsa pub").to_owned();
    assert!(rsa_priv.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(rsa_pub.starts_with("ssh-rsa "));

    // sshKey.create stores enc:v1: ciphertext and ignores client-supplied organizationId
    let res = trpc_mutation(
        &addr,
        "sshKey.create",
        json!({
            "name": "Deploy Ed25519",
            "description": "CI key",
            "publicKey": ed_pub,
            "privateKey": ed_priv,
            "organizationId": "org_b"
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let created_key = res.trpc_data();
    let key_id = created_key["sshKeyId"].as_str().expect("key id").to_owned();
    assert_eq!(created_key["organizationId"], "org_a");
    assert!(created_key.get("privateKey").is_none());
    assert!(!res.text().contains("BEGIN OPENSSH"));
    assert!(!res.text().contains(ENCRYPTION_PREFIX));

    let stored_priv: String =
        sqlx::query_scalar(r#"SELECT "privateKey" FROM "ssh-key" WHERE "sshKeyId" = $1"#)
            .bind(&key_id)
            .fetch_one(&pool)
            .await
            .expect("stored private key");
    assert!(stored_priv.starts_with(ENCRYPTION_PREFIX));
    assert_eq!(services.cipher.decrypt(&stored_priv).expect("decrypt"), ed_priv);

    // Also verify RSA key accepted & encrypted
    let res = trpc_mutation(
        &addr,
        "sshKey.create",
        json!({
            "name": "Deploy RSA",
            "publicKey": rsa_pub,
            "privateKey": rsa_priv
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let rsa_key_id = res.trpc_data()["sshKeyId"]
        .as_str()
        .expect("rsa key id")
        .to_owned();
    let stored_rsa: String =
        sqlx::query_scalar(r#"SELECT "privateKey" FROM "ssh-key" WHERE "sshKeyId" = $1"#)
            .bind(&rsa_key_id)
            .fetch_one(&pool)
            .await
            .expect("stored rsa");
    assert!(stored_rsa.starts_with(ENCRYPTION_PREFIX));

    // sshKey.all NEVER exposes privateKey
    let res = trpc_query(&addr, "sshKey.all", None, &owner_a.cookie).await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data().as_array().unwrap().len(), 2);
    assert!(!res.text().contains("privateKey"));
    assert!(!res.text().contains(ENCRYPTION_PREFIX));
    assert!(!res.text().contains("BEGIN OPENSSH"));

    // sshKey.allForApps returns only { sshKeyId, name } even for member
    let res = trpc_query(&addr, "sshKey.allForApps", None, &member_a.cookie).await;
    assert_eq!(res.status, 200, "{}", res.text());
    let app_keys = res.trpc_data();
    assert_eq!(app_keys.as_array().unwrap().len(), 2);
    assert!(app_keys[0].get("publicKey").is_none());
    assert!(app_keys[0].get("privateKey").is_none());

    // sshKey.one NEVER exposes privateKey (even to owner!)
    let res = trpc_query(
        &addr,
        "sshKey.one",
        Some(json!({ "sshKeyId": key_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let one_key = res.trpc_data();
    assert_eq!(one_key["name"], "Deploy Ed25519");
    assert!(one_key.get("privateKey").is_none());
    assert!(!res.text().contains(ENCRYPTION_PREFIX));
    assert!(!res.text().contains("BEGIN OPENSSH"));

    // Cross-org denied on sshKey.one / update / remove
    let res = trpc_query(
        &addr,
        "sshKey.one",
        Some(json!({ "sshKeyId": key_id })),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");
    assert!(!res.text().contains("Deploy Ed25519"));

    let res = trpc_mutation(
        &addr,
        "sshKey.update",
        json!({ "sshKeyId": key_id, "name": "Stolen" }),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    let res = trpc_mutation(
        &addr,
        "sshKey.remove",
        json!({ "sshKeyId": key_id }),
        &owner_b.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // sshKey.update works and never returns privateKey
    let res = trpc_mutation(
        &addr,
        "sshKey.update",
        json!({
            "sshKeyId": key_id,
            "name": "Deploy Ed25519 v2",
            "description": null,
            "lastUsedAt": "2026-12-27T07:00:00Z"
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let upd_key = res.trpc_data();
    assert_eq!(upd_key["name"], "Deploy Ed25519 v2");
    assert!(upd_key["description"].is_null());
    assert!(upd_key.get("privateKey").is_none());

    // sshKey.remove refuses when linked to cloud_server
    sqlx::query(
        r#"
        INSERT INTO "cloud_server" ("cloudServerId", "organizationId", "plan", "status", "zone", "sshKeyId", "createdAt", "updatedAt")
        VALUES ('cs_1', 'org_a', 'small', 'ready', 'us-east', $1, $2, $2)
        "#,
    )
    .bind(&key_id)
    .bind(Utc::now().to_rfc3339())
    .execute(&pool)
    .await
    .expect("seed cloud_server");
    let res = trpc_mutation(
        &addr,
        "sshKey.remove",
        json!({ "sshKeyId": key_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    // Unlink and delete succeeds
    sqlx::query(r#"DELETE FROM "cloud_server" WHERE "cloudServerId" = 'cs_1'"#)
        .execute(&pool)
        .await
        .expect("unlink cloud_server");
    let res = trpc_mutation(
        &addr,
        "sshKey.remove",
        json!({ "sshKeyId": key_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert!(res.trpc_data().get("privateKey").is_none());

    // Sensitive action verification required for project.remove / environment.remove / sshKey.create / remove / update
    sqlx::query(
        r#"UPDATE "organization" SET "require_sensitive_action_verification" = true WHERE "id" = 'org_a'"#,
    )
    .execute(&pool)
    .await
    .expect("enable sensitive verification");
    let stale_owner = seed_user(
        &pool,
        "user_a_stale",
        "stale-a@example.com",
        "org_a",
        "owner",
        10,
    )
    .await;
    let res = trpc_mutation(
        &addr,
        "project.remove",
        json!({ "projectId": dup_proj_id }),
        &stale_owner.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");
    let res = trpc_mutation(
        &addr,
        "sshKey.remove",
        json!({ "sshKeyId": rsa_key_id }),
        &stale_owner.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": staging_id }),
        &stale_owner.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Fresh owner can delete cloned project and staging env
    let res = trpc_mutation(
        &addr,
        "project.remove",
        json!({ "projectId": dup_proj_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["projectId"], dup_proj_id);

    // Disable sensitive verification for Round 1 authorization ordering and duplication tests.
    sqlx::query(
        r#"UPDATE "organization" SET "require_sensitive_action_verification" = false WHERE "id" = 'org_a'"#,
    )
    .execute(&pool)
    .await
    .expect("disable sensitive verification");

    // Round 1 Fix #1: Same-org member lacking environment:delete (and/or project/env access)
    // calling environment.remove on the default environment MUST get FORBIDDEN, NOT BAD_REQUEST.
    let unpriv_member = seed_user(
        &pool,
        "user_a_no_env_del",
        "no-env-del@example.com",
        "org_a",
        "member",
        0,
    )
    .await;
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": prod_env_a_id }),
        &unpriv_member.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Even with canDeleteEnvironments = true, missing project/env access MUST return FORBIDDEN.
    sqlx::query(
        r#"UPDATE "member" SET "canDeleteEnvironments" = true WHERE "user_id" = 'user_a_no_env_del' AND "organization_id" = 'org_a'"#,
    )
    .execute(&pool)
    .await
    .expect("grant env delete without resource access");
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": prod_env_a_id }),
        &unpriv_member.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Round 1 Fix #2a: project.duplicate rejects a service belonging to a DIFFERENT environment
    // in the same org (staging_id vs prod_env_a_id).
    seed_application(
        &pool,
        "app_other_env",
        "staging-only-app",
        "staging-only-app-111222",
        &staging_id,
        "idle",
        "user_a_owner",
        None,
    )
    .await;
    let res = trpc_mutation(
        &addr,
        "project.duplicate",
        json!({
            "sourceEnvironmentId": prod_env_a_id,
            "name": "Cross-Env Reject",
            "includeServices": true,
            "selectedServices": [{ "id": "app_other_env", "type": "application" }],
            "duplicateInSameProject": false
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "BAD_REQUEST");

    // Round 1 Fix #2b: project.duplicate requires service:create when duplicating selected services.
    let no_svc_create_member = seed_user(
        &pool,
        "user_a_no_svc_create",
        "no-svc-create@example.com",
        "org_a",
        "member",
        0,
    )
    .await;
    sqlx::query(
        r#"
        UPDATE "member"
        SET "canCreateProjects" = true,
            "canCreateServices" = false,
            "accesedProjects" = ARRAY[$1],
            "accessedEnvironments" = ARRAY[$2],
            "accesedServices" = ARRAY['app_a1']
        WHERE "user_id" = 'user_a_no_svc_create' AND "organization_id" = 'org_a'
        "#,
    )
    .bind(&proj_a_id)
    .bind(&prod_env_a_id)
    .execute(&pool)
    .await
    .expect("grant project create without service create");
    let res = trpc_mutation(
        &addr,
        "project.duplicate",
        json!({
            "sourceEnvironmentId": prod_env_a_id,
            "name": "Denied Service Duplicate",
            "includeServices": true,
            "selectedServices": [{ "id": "app_a1", "type": "application" }],
            "duplicateInSameProject": false
        }),
        &no_svc_create_member.cookie,
    )
    .await;
    assert_eq!(res.trpc_error_code(), "FORBIDDEN");

    // Round 1 Fix #2c: project.duplicate clones backups for compose and libsql.
    sqlx::query(
        r#"
        INSERT INTO "destination" (
            "destinationId", "name", "accessKey", "secretAccessKey",
            "bucket", "region", "endpoint", "organizationId"
        )
        VALUES ('dst_a1', 's3-main', 'ak', 'sk', 'backups', 'us-east-1', 'https://s3.example.com', 'org_a')
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed destination");
    sqlx::query(
        r#"
        INSERT INTO "compose" ("composeId", "name", "appName", "environmentId", "assignedTo", "createdAt")
        VALUES ('cmp_a1', 'stack-app', 'stack-app-abc123', $1, 'user_a_owner', $2)
        "#,
    )
    .bind(&prod_env_a_id)
    .bind(Utc::now().to_rfc3339())
    .execute(&pool)
    .await
    .expect("seed compose");
    sqlx::query(
        r#"
        INSERT INTO "libsql" (
            "libsqlId", "name", "appName", "databaseUser", "databasePassword",
            "dockerImage", "createdAt", "environmentId", "assignedTo"
        )
        VALUES ('lsq_a1', 'edge-db', 'edge-db-def456', 'admin', 'pw', 'ghcr.io/tursodatabase/libsql-server:latest', $1, $2, 'user_a_owner')
        "#,
    )
    .bind(Utc::now().to_rfc3339())
    .bind(&prod_env_a_id)
    .execute(&pool)
    .await
    .expect("seed libsql");
    sqlx::query(
        r#"
        INSERT INTO "backup" (
            "backupId", "appName", "schedule", "enabled", "database", "prefix",
            "destinationId", "backupType", "databaseType", "composeId"
        )
        VALUES ('bkp_cmp_a1', 'backup-cmp-abc123', '0 0 * * *', true, 'stack', 'cmp/', 'dst_a1', 'compose'::"backupType", 'postgres'::"databaseType", 'cmp_a1')
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed compose backup");
    sqlx::query(
        r#"
        INSERT INTO "backup" (
            "backupId", "appName", "schedule", "enabled", "database", "prefix",
            "destinationId", "backupType", "databaseType", "libsqlId"
        )
        VALUES ('bkp_lsq_a1', 'backup-lsq-def456', '0 1 * * *', true, 'edge', 'lsq/', 'dst_a1', 'database'::"backupType", 'libsql'::"databaseType", 'lsq_a1')
        "#,
    )
    .execute(&pool)
    .await
    .expect("seed libsql backup");

    let res = trpc_mutation(
        &addr,
        "project.duplicate",
        json!({
            "sourceEnvironmentId": prod_env_a_id,
            "name": "Backup Clone",
            "includeServices": true,
            "selectedServices": [
                { "id": "cmp_a1", "type": "compose" },
                { "id": "lsq_a1", "type": "libsql" }
            ],
            "duplicateInSameProject": false
        }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let backup_clone_env_id = res.trpc_data()["environmentId"]
        .as_str()
        .expect("backup clone env id")
        .to_owned();
    let cloned_cmp_id: String =
        sqlx::query_scalar(r#"SELECT "composeId" FROM "compose" WHERE "environmentId" = $1"#)
            .bind(&backup_clone_env_id)
            .fetch_one(&pool)
            .await
            .expect("cloned compose");
    let cloned_lsq_id: String =
        sqlx::query_scalar(r#"SELECT "libsqlId" FROM "libsql" WHERE "environmentId" = $1"#)
            .bind(&backup_clone_env_id)
            .fetch_one(&pool)
            .await
            .expect("cloned libsql");

    let cmp_bkp = sqlx::query(
        r#"SELECT "backupId", "appName" FROM "backup" WHERE "composeId" = $1"#,
    )
    .bind(&cloned_cmp_id)
    .fetch_one(&pool)
    .await
    .expect("cloned compose backup");
    assert_ne!(cmp_bkp.get::<String, _>("backupId"), "bkp_cmp_a1");
    assert_ne!(cmp_bkp.get::<String, _>("appName"), "backup-cmp-abc123");

    let lsq_bkp = sqlx::query(
        r#"SELECT "backupId", "appName" FROM "backup" WHERE "libsqlId" = $1"#,
    )
    .bind(&cloned_lsq_id)
    .fetch_one(&pool)
    .await
    .expect("cloned libsql backup");
    assert_ne!(lsq_bkp.get::<String, _>("backupId"), "bkp_lsq_a1");
    assert_ne!(lsq_bkp.get::<String, _>("appName"), "backup-lsq-def456");

    sqlx::query(r#"DELETE FROM "application" WHERE "applicationId" = 'app_other_env'"#)
        .execute(&pool)
        .await
        .expect("cleanup staging app");
    let res = trpc_mutation(
        &addr,
        "environment.remove",
        json!({ "environmentId": staging_id }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());

    // decrypt_env passes through plaintext and rejects corrupted enc:v1: ciphertext without leaking it.
    let plain_proj = trpc_mutation(
        &addr,
        "project.create",
        json!({ "name": "env-decrypt-check" }),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(plain_proj.status, 200, "{}", plain_proj.text());
    let plain_proj_id = plain_proj.trpc_data()["project"]["projectId"]
        .as_str()
        .expect("projectId")
        .to_owned();

    sqlx::query(r#"UPDATE "project" SET "env" = 'LEGACY_PLAIN=ok' WHERE "projectId" = $1"#)
        .bind(&plain_proj_id)
        .execute(&pool)
        .await
        .expect("set plaintext env");
    let res = trpc_query(
        &addr,
        "project.one",
        Some(json!({ "projectId": plain_proj_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    assert_eq!(res.trpc_data()["env"], "LEGACY_PLAIN=ok");

    let corrupted = "enc:v1:NOT_VALID_BASE64_CIPHERTEXT_SENTINEL";
    sqlx::query(r#"UPDATE "project" SET "env" = $2 WHERE "projectId" = $1"#)
        .bind(&plain_proj_id)
        .bind(corrupted)
        .execute(&pool)
        .await
        .expect("set corrupted env");
    let res = trpc_query(
        &addr,
        "project.one",
        Some(json!({ "projectId": plain_proj_id })),
        &owner_a.cookie,
    )
    .await;
    assert_eq!(
        res.status,
        500,
        "expected 500 on corrupted enc:v1: env, got {} {}",
        res.status,
        res.text()
    );
    assert!(
        !res.text().contains("enc:v1:") && !res.text().contains("NOT_VALID_BASE64_CIPHERTEXT_SENTINEL"),
        "error response leaked ciphertext: {}",
        res.text()
    );

    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
