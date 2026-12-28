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
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "api-core-a-test-secret-do-not-use-in-production-0123456789abcdef";
const TEST_PASS: &str = "Str0ng!Pass#2026";
const NEW_PASS: &str = "N3wStr0ng!Pass#2027";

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
    let db_name = format!("dogploy_api_a_{}_{}", std::process::id(), nanos);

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

    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#))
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
        BasePaths::new("/tmp/dogploy-api-a-test"),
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

async fn trpc_query(addr: &str, path: &str, input: Option<Value>, auth_header: Option<(&str, &str)>) -> RawResponse {
    let mut target = format!("/api/trpc/{path}");
    if let Some(inp) = input {
        let encoded = urlencoding::encode(&json!({ "json": inp }).to_string()).into_owned();
        target.push_str(&format!("?input={encoded}"));
    }
    let mut headers = Vec::new();
    if let Some(h) = auth_header {
        headers.push(h);
    }
    send_raw(addr, "GET", &target, &headers, "").await
}

async fn trpc_mutation(
    addr: &str,
    path: &str,
    input: Value,
    auth_header: Option<(&str, &str)>,
) -> RawResponse {
    let body = json!({ "json": input }).to_string();
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(h) = auth_header {
        headers.push(h);
    }
    send_raw(addr, "POST", &format!("/api/trpc/{path}"), &headers, &body).await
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

#[allow(clippy::too_many_arguments)]
async fn seed_user_row(
    pool: &PgPool,
    user_id: &str,
    email: &str,
    password: Option<&str>,
    two_factor_enabled: bool,
) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "createdAt", "created_at",
            "email", "email_verified", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, $2, 'Test', $3, $4, $5, true, $4, 'user', $6)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(user_id)
    .bind(Utc::now().to_rfc3339())
    .bind(now)
    .bind(email)
    .bind(two_factor_enabled)
    .execute(pool)
    .await
    .expect("insert user");

    if let Some(pw) = password {
        let hash = hash_password(pw).expect("hash password");
        sqlx::query(
            r#"
            INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
            VALUES ($1, $2, 'credential', $2, $3, $4, $4)
            ON CONFLICT ("id") DO NOTHING
            "#,
        )
        .bind(format!("acct-{user_id}"))
        .bind(user_id)
        .bind(hash)
        .bind(now)
        .execute(pool)
        .await
        .expect("insert account");
    }
}

#[allow(clippy::too_many_arguments)]
async fn seed_user(
    pool: &PgPool,
    user_id: &str,
    email: &str,
    password: Option<&str>,
    org_id: &str,
    role: &str,
    token: &str,
    session_age_secs: i64,
    two_factor_enabled: bool,
) -> SeededUser {
    let now = Utc::now().naive_utc();
    let created = now - Duration::seconds(session_age_secs);
    let expires = now + Duration::days(3);
    let session_id = format!("sess-{user_id}-{token}");

    seed_user_row(pool, user_id, email, password, two_factor_enabled).await;

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
        VALUES ($1, $2, $3, $4, $5, true)
        ON CONFLICT ("id") DO NOTHING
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

    sqlx::query(
        r#"
        INSERT INTO "session" (
            "id", "expires_at", "token", "created_at", "updated_at",
            "user_id", "active_organization_id", "auth_method"
        )
        VALUES ($1, $2, $3, $4, $4, $5, $6, 'password')
        "#,
    )
    .bind(&session_id)
    .bind(expires)
    .bind(token)
    .bind(created)
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert session");

    SeededUser {
        session_id,
        cookie: cookie_header(token),
    }
}

async fn seed_org(pool: &PgPool, org_id: &str, name: &str, owner_id: &str) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
        VALUES ($1, $2, $3, $4, $5)
        "#,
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

async fn seed_settings(pool: &PgPool, instance_owner_id: &str) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "webServerSettings" ("id", "instanceOwnerId", "created_at", "updated_at")
        VALUES ('settings-1', $1, $2, $2)
        "#,
    )
    .bind(instance_owner_id)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert settings");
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

fn api_key_sha256_b64url(raw: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
}

async fn run_all_tests(pool: PgPool) {
    let (addr, services, handle) = spawn_test_server(pool.clone()).await;

    // Seed users first to satisfy organization.owner_id FK, then orgs/settings/members/sessions.
    seed_user_row(&pool, "owner-a", "owner-a@example.com", Some(TEST_PASS), false).await;
    seed_user_row(&pool, "owner-b", "owner-b@example.com", Some(TEST_PASS), false).await;
    seed_org(&pool, "org-a", "Alpha Org", "owner-a").await;
    seed_org(&pool, "org-b", "Beta Org", "owner-b").await;
    seed_settings(&pool, "owner-a").await;

    let owner_a = seed_user(
        &pool,
        "owner-a",
        "owner-a@example.com",
        Some(TEST_PASS),
        "org-a",
        "owner",
        "tok-owner-a",
        0,
        false,
    )
    .await;
    let member_a = seed_user(
        &pool,
        "member-a",
        "member-a@example.com",
        Some(TEST_PASS),
        "org-a",
        "member",
        "tok-member-a",
        0,
        false,
    )
    .await;
    let sso_a = seed_user(
        &pool,
        "sso-a",
        "sso-a@example.com",
        None,
        "org-a",
        "member",
        "tok-sso-a",
        0,
        false,
    )
    .await;
    let owner_b = seed_user(
        &pool,
        "owner-b",
        "owner-b@example.com",
        Some(TEST_PASS),
        "org-b",
        "owner",
        "tok-owner-b",
        0,
        false,
    )
    .await;
    let two_fa_user = seed_user(
        &pool,
        "twofa-a",
        "twofa-a@example.com",
        Some(TEST_PASS),
        "org-a",
        "member",
        "tok-twofa-a",
        600,
        true,
    )
    .await;

    seed_server(&pool, "srv-org-b", "org-b", "Beta Server").await;

    // Seed cross-org project -> environment -> application inside org-b for accessedServices isolation test.
    let now_iso = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId") VALUES ('proj-org-b', 'Beta Proj', $1, 'org-b')"#,
    )
    .bind(&now_iso)
    .execute(&pool)
    .await
    .expect("insert org-b project");
    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "createdAt", "projectId") VALUES ('env-org-b', 'prod', $1, 'proj-org-b')"#,
    )
    .bind(&now_iso)
    .execute(&pool)
    .await
    .expect("insert org-b environment");
    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "createdAt", "environmentId") VALUES ('app-org-b', 'Beta App', 'beta-app', $1, 'env-org-b')"#,
    )
    .bind(&now_iso)
    .execute(&pool)
    .await
    .expect("insert org-b application");

    let rl_upd_user = seed_user(
        &pool,
        "rl-upd-a",
        "rl-upd-a@example.com",
        Some(TEST_PASS),
        "org-a",
        "member",
        "tok-rl-upd-a",
        0,
        false,
    )
    .await;
    let auth_rl_upd = ("Cookie", rl_upd_user.cookie.as_str());

    // Grant member-a specific legacy flags to verify getPermissions reflection.
    sqlx::query(
        r#"
        UPDATE "member"
        SET "canCreateProjects" = true, "canAccessToSSHKeys" = true
        WHERE "user_id" = 'member-a' AND "organization_id" = 'org-a'
        "#,
    )
    .execute(&pool)
    .await
    .expect("update member flags");

    let auth_a = ("Cookie", owner_a.cookie.as_str());
    let auth_member_a = ("Cookie", member_a.cookie.as_str());
    let auth_sso_a = ("Cookie", sso_a.cookie.as_str());
    let auth_b = ("Cookie", owner_b.cookie.as_str());
    let auth_2fa = ("Cookie", two_fa_user.cookie.as_str());

    // -------------------------------------------------------------------------
    // 0. Unauthenticated & unported checks
    // -------------------------------------------------------------------------
    let unauth = trpc_query(&addr, "organization.active", None, None).await;
    assert_eq!(unauth.status, 401, "expected 401: {}", unauth.text());
    assert_eq!(unauth.trpc_error_code(), "UNAUTHORIZED");

    let unported = trpc_mutation(
        &addr,
        "settings.updateEnforceSSO",
        json!({ "enforceSSO": true }),
        Some(auth_a),
    )
    .await;
    assert_eq!(unported.status, 501, "expected 501: {}", unported.text());
    assert_eq!(unported.trpc_error_code(), "NOT_IMPLEMENTED");

    // -------------------------------------------------------------------------
    // 1. Organization router (14 procedures)
    // -------------------------------------------------------------------------
    // Non-instance-owner cannot create organization in self-hosted mode.
    let denied_create = trpc_mutation(
        &addr,
        "organization.create",
        json!({ "name": "Unauthorized Org" }),
        Some(auth_b),
    )
    .await;
    assert_eq!(denied_create.status, 403, "{}", denied_create.text());

    let created_org_res = trpc_mutation(
        &addr,
        "organization.create",
        json!({ "name": "Gamma Org", "logo": "https://example.com/logo.png" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(created_org_res.status, 200, "{}", created_org_res.text());
    let org_c_id = created_org_res.trpc_data()["id"]
        .as_str()
        .expect("org_c_id")
        .to_owned();
    assert_eq!(created_org_res.trpc_data()["name"], "Gamma Org");

    // organization.all only returns caller's orgs and hides accessed* columns.
    let all_a = trpc_query(&addr, "organization.all", None, Some(auth_a)).await;
    assert_eq!(all_a.status, 200, "{}", all_a.text());
    let all_a_data = all_a.trpc_data();
    let all_arr = all_a_data.as_array().expect("org array");
    let ids: Vec<&str> = all_arr.iter().filter_map(|o| o["id"].as_str()).collect();
    assert!(ids.contains(&"org-a"));
    assert!(ids.contains(&org_c_id.as_str()));
    assert!(!ids.contains(&"org-b"));
    let first_member = &all_arr[0]["members"][0];
    assert!(first_member.get("accessedProjects").is_none());
    assert!(first_member.get("accessedEnvironments").is_none());
    assert!(first_member.get("accessedServices").is_none());

    // organization.active
    let active_a = trpc_query(&addr, "organization.active", None, Some(auth_a)).await;
    assert_eq!(active_a.status, 200, "{}", active_a.text());
    assert_eq!(active_a.trpc_data()["id"], "org-a");

    // organization.one cross-org denied without leaking fields.
    let one_cross = trpc_query(
        &addr,
        "organization.one",
        Some(json!({ "organizationId": "org-b" })),
        Some(auth_a),
    )
    .await;
    assert_eq!(one_cross.status, 403, "{}", one_cross.text());
    assert!(!one_cross.text().contains("Beta Org"));

    // organization.update
    let upd_cross = trpc_mutation(
        &addr,
        "organization.update",
        json!({ "organizationId": "org-b", "name": "Hacked" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_cross.status, 403, "{}", upd_cross.text());

    let upd_owner_role = trpc_mutation(
        &addr,
        "organization.update",
        json!({ "organizationId": "org-a", "name": "Alpha", "defaultRole": "owner" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_owner_role.status, 403, "{}", upd_owner_role.text());

    let upd_custom_role = trpc_mutation(
        &addr,
        "organization.update",
        json!({ "organizationId": "org-a", "name": "Alpha", "defaultRole": "custom-ent" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_custom_role.status, 403, "{}", upd_custom_role.text());

    let upd_ok = trpc_mutation(
        &addr,
        "organization.update",
        json!({ "organizationId": org_c_id, "name": "Gamma Updated", "defaultRole": "member" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_ok.status, 200, "{}", upd_ok.text());
    assert_eq!(upd_ok.trpc_data()["name"], "Gamma Updated");
    assert_eq!(upd_ok.trpc_data()["defaultRole"], "member");

    // organization.setDefault
    let set_def_cross = trpc_mutation(
        &addr,
        "organization.setDefault",
        json!({ "organizationId": "org-b" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(set_def_cross.status, 403, "{}", set_def_cross.text());

    let set_def_ok = trpc_mutation(
        &addr,
        "organization.setDefault",
        json!({ "organizationId": org_c_id }),
        Some(auth_a),
    )
    .await;
    assert_eq!(set_def_ok.status, 200, "{}", set_def_ok.text());
    assert_eq!(set_def_ok.trpc_data()["success"], true);

    let default_orgs: Vec<String> = sqlx::query_scalar(
        r#"SELECT "organization_id" FROM "member" WHERE "user_id" = 'owner-a' AND "is_default" = true"#,
    )
    .fetch_all(&pool)
    .await
    .expect("query defaults");
    assert_eq!(default_orgs, vec![org_c_id.clone()]);

    // Restore org-a as default.
    let _ = trpc_mutation(
        &addr,
        "organization.setDefault",
        json!({ "organizationId": "org-a" }),
        Some(auth_a),
    )
    .await;

    // organization.updateSignInRequirement prevents owner self-lockout.
    let bad_2fa_req = trpc_mutation(
        &addr,
        "organization.updateSignInRequirement",
        json!({ "requirement": "two_factor" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(bad_2fa_req.status, 400, "{}", bad_2fa_req.text());

    let bad_passkey_req = trpc_mutation(
        &addr,
        "organization.updateSignInRequirement",
        json!({ "requirement": "passkey" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(bad_passkey_req.status, 400, "{}", bad_passkey_req.text());

    let ok_none_req = trpc_mutation(
        &addr,
        "organization.updateSignInRequirement",
        json!({ "requirement": "none" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(ok_none_req.status, 200, "{}", ok_none_req.text());
    assert_eq!(ok_none_req.trpc_data(), true);

    // organization.inviteMember / allInvitations / removeInvitation
    let inv_owner = trpc_mutation(
        &addr,
        "organization.inviteMember",
        json!({ "email": "new@example.com", "role": "owner" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(inv_owner.status, 403, "{}", inv_owner.text());

    let inv_ok = trpc_mutation(
        &addr,
        "organization.inviteMember",
        json!({ "email": "NewUser@Example.com", "role": "member" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(inv_ok.status, 200, "{}", inv_ok.text());
    assert_eq!(inv_ok.trpc_data()["email"], "newuser@example.com");
    let inv_id = inv_ok.trpc_data()["id"].as_str().expect("inv id").to_owned();

    let inv_dup = trpc_mutation(
        &addr,
        "organization.inviteMember",
        json!({ "email": "newuser@example.com", "role": "member" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(inv_dup.status, 409, "{}", inv_dup.text());

    let inv_list = trpc_query(&addr, "organization.allInvitations", None, Some(auth_a)).await;
    assert_eq!(inv_list.status, 200, "{}", inv_list.text());
    let inv_list_data = inv_list.trpc_data();
    assert!(inv_list_data
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == inv_id));

    let inv_cross_rm = trpc_mutation(
        &addr,
        "organization.removeInvitation",
        json!({ "invitationId": inv_id }),
        Some(auth_b),
    )
    .await;
    assert_eq!(inv_cross_rm.status, 403, "{}", inv_cross_rm.text());

    let inv_rm = trpc_mutation(
        &addr,
        "organization.removeInvitation",
        json!({ "invitationId": inv_id }),
        Some(auth_a),
    )
    .await;
    assert_eq!(inv_rm.status, 200, "{}", inv_rm.text());

    // organization.updateMemberRole
    let role_self = trpc_mutation(
        &addr,
        "organization.updateMemberRole",
        json!({ "memberId": "mem-owner-a-org-a", "role": "admin" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(role_self.status, 403, "{}", role_self.text());

    let role_cross = trpc_mutation(
        &addr,
        "organization.updateMemberRole",
        json!({ "memberId": "mem-owner-b-org-b", "role": "member" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(role_cross.status, 403, "{}", role_cross.text());

    let role_ok = trpc_mutation(
        &addr,
        "organization.updateMemberRole",
        json!({ "memberId": "mem-member-a-org-a", "role": "admin" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(role_ok.status, 200, "{}", role_ok.text());
    assert_eq!(role_ok.trpc_data(), true);

    // Revert member-a back to member for RBAC checks below.
    let role_revert = trpc_mutation(
        &addr,
        "organization.updateMemberRole",
        json!({ "memberId": "mem-member-a-org-a", "role": "member" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(role_revert.status, 200, "{}", role_revert.text());

    // organization.delete: cannot delete only org (owner-b), cannot cross-org delete, can delete 2nd org.
    let del_only = trpc_mutation(
        &addr,
        "organization.delete",
        json!({ "organizationId": "org-b" }),
        Some(auth_b),
    )
    .await;
    assert_eq!(del_only.status, 403, "{}", del_only.text());

    let del_cross = trpc_mutation(
        &addr,
        "organization.delete",
        json!({ "organizationId": "org-b" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(del_cross.status, 403, "{}", del_cross.text());

    let del_c = trpc_mutation(
        &addr,
        "organization.delete",
        json!({ "organizationId": org_c_id }),
        Some(auth_a),
    )
    .await;
    assert_eq!(del_c.status, 200, "{}", del_c.text());

    // -------------------------------------------------------------------------
    // 2. User router (core 10 procedures)
    // -------------------------------------------------------------------------
    let user_get = trpc_query(&addr, "user.get", None, Some(auth_a)).await;
    assert_eq!(user_get.status, 200, "{}", user_get.text());
    assert_eq!(user_get.trpc_data()["isInstanceOwner"], true);
    assert_eq!(user_get.trpc_data()["user"]["email"], "owner-a@example.com");
    assert!(user_get.trpc_data().get("accessedProjects").is_none());

    let perms_owner = trpc_query(&addr, "user.getPermissions", None, Some(auth_a)).await;
    assert_eq!(perms_owner.status, 200, "{}", perms_owner.text());
    assert_eq!(perms_owner.trpc_data()["organization"]["delete"], true);
    assert_eq!(perms_owner.trpc_data()["registry"]["create"], true);

    let perms_member = trpc_query(&addr, "user.getPermissions", None, Some(auth_member_a)).await;
    assert_eq!(perms_member.status, 200, "{}", perms_member.text());
    assert_eq!(perms_member.trpc_data()["project"]["create"], true);
    assert_eq!(perms_member.trpc_data()["sshKeys"]["create"], true);
    assert_eq!(perms_member.trpc_data()["registry"]["read"], false);
    assert_eq!(perms_member.trpc_data()["member"]["read"], false);

    // user.all
    let member_denied_all = trpc_query(&addr, "user.all", None, Some(auth_member_a)).await;
    assert_eq!(member_denied_all.status, 403, "{}", member_denied_all.text());

    let users_all = trpc_query(&addr, "user.all", None, Some(auth_a)).await;
    assert_eq!(users_all.status, 200, "{}", users_all.text());
    let users_all_data = users_all.trpc_data();
    let user_emails: Vec<&str> = users_all_data
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["user"]["email"].as_str())
        .collect();
    assert!(user_emails.contains(&"owner-a@example.com"));
    assert!(user_emails.contains(&"member-a@example.com"));
    assert!(!user_emails.contains(&"owner-b@example.com"));

    // user.one
    let one_cross_user = trpc_query(
        &addr,
        "user.one",
        Some(json!({ "userId": "owner-b" })),
        Some(auth_a),
    )
    .await;
    assert_eq!(one_cross_user.status, 404, "{}", one_cross_user.text());

    let one_member_other = trpc_query(
        &addr,
        "user.one",
        Some(json!({ "userId": "owner-a" })),
        Some(auth_member_a),
    )
    .await;
    assert_eq!(one_member_other.status, 403, "{}", one_member_other.text());

    let one_ok = trpc_query(
        &addr,
        "user.one",
        Some(json!({ "userId": "member-a" })),
        Some(auth_a),
    )
    .await;
    assert_eq!(one_ok.status, 200, "{}", one_ok.text());
    assert_eq!(one_ok.trpc_data()["user"]["email"], "member-a@example.com");

    // user.checkUserOrganizations
    let count_self = trpc_query(
        &addr,
        "user.checkUserOrganizations",
        Some(json!({ "userId": "owner-a" })),
        Some(auth_a),
    )
    .await;
    assert_eq!(count_self.status, 200, "{}", count_self.text());
    assert_eq!(count_self.trpc_data(), 1);

    let count_cross = trpc_query(
        &addr,
        "user.checkUserOrganizations",
        Some(json!({ "userId": "owner-b" })),
        Some(auth_a),
    )
    .await;
    assert_eq!(count_cross.status, 403, "{}", count_cross.text());

    // user.hasPassword / haveRootAccess
    let has_pw = trpc_query(&addr, "user.hasPassword", None, Some(auth_a)).await;
    assert_eq!(has_pw.status, 200, "{}", has_pw.text());
    assert_eq!(has_pw.trpc_data(), true);

    let no_pw = trpc_query(&addr, "user.hasPassword", None, Some(auth_sso_a)).await;
    assert_eq!(no_pw.status, 200, "{}", no_pw.text());
    assert_eq!(no_pw.trpc_data(), false);

    let root_access = trpc_query(&addr, "user.haveRootAccess", None, Some(auth_a)).await;
    assert_eq!(root_access.status, 200, "{}", root_access.text());
    assert_eq!(root_access.trpc_data(), false);

    // user.createApiKey: cross-org denied, invalid name > 32 denied, enterprise role denied, valid key authenticates!
    let key_cross = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({ "name": "cross", "metadata": { "organizationId": "org-b" } }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_cross.status, 403, "{}", key_cross.text());

    let key_long = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({ "name": "a".repeat(33), "metadata": { "organizationId": "org-a" } }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_long.status, 400, "{}", key_long.text());

    let key_ent = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({
            "name": "ent-key",
            "metadata": { "organizationId": "org-a" },
            "access": { "type": "role", "role": "custom-ent", "resources": null }
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_ent.status, 403, "{}", key_ent.text());

    // Reject cross-org accessedServices and unknown/invalid access.capabilities keys.
    let key_cross_svc = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({
            "name": "cross-svc",
            "metadata": { "organizationId": "org-a" },
            "access": {
                "type": "readOnly",
                "resources": {
                    "accessedProjects": [],
                    "accessedEnvironments": [],
                    "accessedServices": ["app-org-b"]
                }
            }
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_cross_svc.status, 403, "{}", key_cross_svc.text());

    let key_bad_cap = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({
            "name": "bad-cap",
            "metadata": { "organizationId": "org-a" },
            "access": {
                "type": "custom",
                "capabilities": { "isSuperAdmin": true },
                "resources": null
            }
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_bad_cap.status, 400, "{}", key_bad_cap.text());

    let key_bad_cap_type = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({
            "name": "bad-cap-type",
            "metadata": { "organizationId": "org-a" },
            "access": {
                "type": "custom",
                "capabilities": { "canCreateProjects": "yes" },
                "resources": null
            }
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_bad_cap_type.status, 400, "{}", key_bad_cap_type.text());

    // Valid custom API key payload using all 10 exact upstream keys (including canAccessToSSHKeys).
    let key_custom_ok = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({
            "name": "custom-exact-keys",
            "metadata": { "organizationId": "org-a" },
            "access": {
                "type": "custom",
                "capabilities": {
                    "canCreateProjects": true,
                    "canDeleteProjects": false,
                    "canCreateEnvironments": true,
                    "canDeleteEnvironments": false,
                    "canCreateServices": true,
                    "canDeleteServices": false,
                    "canAccessToDocker": true,
                    "canAccessToTraefikFiles": false,
                    "canAccessToSSHKeys": true,
                    "canAccessToGitProviders": true
                },
                "resources": null
            }
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_custom_ok.status, 200, "{}", key_custom_ok.text());
    let custom_key_id = key_custom_ok.trpc_data()["id"]
        .as_str()
        .expect("custom key id")
        .to_owned();
    let stored_access: Value =
        sqlx::query_scalar(r#"SELECT "access" FROM "apikey" WHERE "id" = $1"#)
            .bind(&custom_key_id)
            .fetch_one(&pool)
            .await
            .expect("query stored access jsonb");
    assert_eq!(
        stored_access,
        json!({
            "type": "custom",
            "capabilities": {
                "canCreateProjects": true,
                "canDeleteProjects": false,
                "canCreateEnvironments": true,
                "canDeleteEnvironments": false,
                "canCreateServices": true,
                "canDeleteServices": false,
                "canAccessToDocker": true,
                "canAccessToTraefikFiles": false,
                "canAccessToSSHKeys": true,
                "canAccessToGitProviders": true
            },
            "resources": null
        })
    );
    // Clean up custom key so signInCompliance apiKeysCount stays 1 for the key created next.
    let _ = trpc_mutation(
        &addr,
        "user.deleteApiKey",
        json!({ "apiKeyId": custom_key_id }),
        Some(auth_a),
    )
    .await;

    let key_res = trpc_mutation(
        &addr,
        "user.createApiKey",
        json!({
            "name": "ci-deploy",
            "prefix": "dp_",
            "expiresIn": 3600,
            "metadata": { "organizationId": "org-a" }
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(key_res.status, 200, "{}", key_res.text());
    let created_key_id = key_res.trpc_data()["id"].as_str().expect("key id").to_owned();
    let raw_api_key = key_res.trpc_data()["key"].as_str().expect("raw key").to_owned();
    assert!(raw_api_key.starts_with("dp_"), "expected prefix dp_");

    // Stored hash must equal SHA-256 base64url unpadded (never plaintext!).
    let stored_hash: String =
        sqlx::query_scalar(r#"SELECT "key" FROM "apikey" WHERE "id" = $1"#)
            .bind(&created_key_id)
            .fetch_one(&pool)
            .await
            .expect("query apikey hash");
    assert_ne!(stored_hash, raw_api_key);
    assert_eq!(stored_hash, api_key_sha256_b64url(&raw_api_key));

    // Plaintext API key must immediately authenticate via x-api-key header.
    let via_key = trpc_query(&addr, "user.get", None, Some(("x-api-key", &raw_api_key))).await;
    assert_eq!(via_key.status, 200, "x-api-key auth failed: {}", via_key.text());
    let via_key_data = via_key.trpc_data();
    assert_eq!(via_key_data["user"]["id"], "owner-a");
    let listed_keys = via_key_data["user"]["apiKeys"].as_array().unwrap();
    assert!(!listed_keys.is_empty());
    assert!(listed_keys[0].get("key").is_none(), "apiKeys list must never expose key hash");

    // organization.signInCompliance reports apiKeysCount accurately.
    let compliance_member = trpc_query(&addr, "organization.signInCompliance", None, Some(auth_member_a)).await;
    assert_eq!(compliance_member.status, 403, "{}", compliance_member.text());

    let compliance = trpc_query(&addr, "organization.signInCompliance", None, Some(auth_a)).await;
    assert_eq!(compliance.status, 200, "{}", compliance.text());
    let compliance_data = compliance.trpc_data();
    let owner_comp = compliance_data
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["userId"] == "owner-a")
        .expect("owner-a compliance row");
    assert_eq!(owner_comp["apiKeysCount"], 1);
    assert_eq!(owner_comp["hasPasswordAccount"], true);

    // user.deleteApiKey: another user cannot delete owner-a's key.
    let del_key_other = trpc_mutation(
        &addr,
        "user.deleteApiKey",
        json!({ "apiKeyId": created_key_id }),
        Some(auth_member_a),
    )
    .await;
    assert_eq!(del_key_other.status, 403, "{}", del_key_other.text());

    let del_key_ok = trpc_mutation(
        &addr,
        "user.deleteApiKey",
        json!({ "apiKeyId": created_key_id }),
        Some(auth_a),
    )
    .await;
    assert_eq!(del_key_ok.status, 200, "{}", del_key_ok.text());
    assert_eq!(del_key_ok.trpc_data(), true);

    // Deleted API key no longer authenticates.
    let revoked_key = trpc_query(&addr, "user.get", None, Some(("x-api-key", &raw_api_key))).await;
    assert_eq!(revoked_key.status, 401, "{}", revoked_key.text());

    // user.update profile + password change revokes other session.
    let extra_sess = seed_user(
        &pool,
        "owner-a",
        "owner-a@example.com",
        None,
        "org-a",
        "owner",
        "tok-owner-a-2",
        0,
        false,
    )
    .await;
    let upd_profile = trpc_mutation(
        &addr,
        "user.update",
        json!({ "firstName": "Alice", "lastName": "Owner", "role": "superadmin" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_profile.status, 200, "{}", upd_profile.text());
    assert_eq!(upd_profile.trpc_data()["firstName"], "Alice");
    assert_ne!(upd_profile.trpc_data()["role"], "superadmin");

    let bad_pw_upd = trpc_mutation(
        &addr,
        "user.update",
        json!({ "currentPassword": "wrong", "password": NEW_PASS }),
        Some(auth_a),
    )
    .await;
    assert_eq!(bad_pw_upd.status, 400, "{}", bad_pw_upd.text());

    let weak_pw_upd = trpc_mutation(
        &addr,
        "user.update",
        json!({ "currentPassword": TEST_PASS, "password": "weak" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(weak_pw_upd.status, 400, "{}", weak_pw_upd.text());

    let ok_pw_upd = trpc_mutation(
        &addr,
        "user.update",
        json!({ "currentPassword": TEST_PASS, "password": NEW_PASS }),
        Some(auth_a),
    )
    .await;
    assert_eq!(ok_pw_upd.status, 200, "{}", ok_pw_upd.text());

    let other_sess_count: i64 =
        sqlx::query_scalar(r#"SELECT count(*) FROM "session" WHERE "id" = $1"#)
            .bind(&extra_sess.session_id)
            .fetch_one(&pool)
            .await
            .expect("count extra session");
    assert_eq!(other_sess_count, 0, "other sessions must be revoked on password change");

    // Atomic rollback: password change + colliding email (23505) must leave password & other session intact.
    let rollback_sess = seed_user(
        &pool,
        "owner-a",
        "owner-a@example.com",
        None,
        "org-a",
        "owner",
        "tok-owner-a-rollback",
        0,
        false,
    )
    .await;
    let pw_before: String = sqlx::query_scalar(
        r#"SELECT "password" FROM "account" WHERE "user_id" = 'owner-a' AND "provider_id" = 'credential'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("password before rollback");
    let conflict_upd = trpc_mutation(
        &addr,
        "user.update",
        json!({
            "email": "owner-b@example.com",
            "currentPassword": NEW_PASS,
            "password": "An0ther!Strong#Pass2028"
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(conflict_upd.status, 400, "{}", conflict_upd.text());
    let pw_after: String = sqlx::query_scalar(
        r#"SELECT "password" FROM "account" WHERE "user_id" = 'owner-a' AND "provider_id" = 'credential'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("password after rollback");
    assert_eq!(pw_after, pw_before, "password update must roll back on email conflict");
    let rollback_sess_count: i64 =
        sqlx::query_scalar(r#"SELECT count(*) FROM "session" WHERE "id" = $1"#)
            .bind(&rollback_sess.session_id)
            .fetch_one(&pool)
            .await
            .expect("count rollback session");
    assert_eq!(rollback_sess_count, 1, "other session must survive rolled-back update");

    // Rate limit repeated wrong currentPassword attempts on user.update (5 attempts then 429).
    for _ in 0..5 {
        let r = trpc_mutation(
            &addr,
            "user.update",
            json!({ "currentPassword": "wrong-current-password", "password": NEW_PASS }),
            Some(auth_rl_upd),
        )
        .await;
        assert_eq!(r.status, 400, "{}", r.text());
    }
    let rl_upd_429 = trpc_mutation(
        &addr,
        "user.update",
        json!({ "currentPassword": TEST_PASS, "password": NEW_PASS }),
        Some(auth_rl_upd),
    )
    .await;
    assert_eq!(rl_upd_429.status, 429, "expected 429 rate limit on user.update: {}", rl_upd_429.text());

    // -------------------------------------------------------------------------
    // 3. sensitiveAction router (3 procedures)
    // -------------------------------------------------------------------------
    let methods = trpc_query(&addr, "sensitiveAction.methods", None, Some(auth_a)).await;
    assert_eq!(methods.status, 200, "{}", methods.text());
    assert_eq!(methods.trpc_data()["password"], true);
    assert_eq!(methods.trpc_data()["requiresTotp"], false);
    assert_eq!(methods.trpc_data()["passkey"], false);

    // Enable sensitive action verification on org-a and age owner-a's session past 5 minutes.
    let enable_sa = trpc_mutation(
        &addr,
        "organization.updateSensitiveActionVerification",
        json!({ "enabled": true }),
        Some(auth_a),
    )
    .await;
    assert_eq!(enable_sa.status, 200, "{}", enable_sa.text());

    let stale_ts = (Utc::now() - Duration::minutes(10)).naive_utc();
    sqlx::query(
        r#"UPDATE "session" SET "created_at" = $1, "sensitive_verified_at" = NULL WHERE "id" = $2"#,
    )
    .bind(stale_ts)
    .bind(&owner_a.session_id)
    .execute(&pool)
    .await
    .expect("age session");

    let unverified = trpc_mutation(&addr, "sensitiveAction.ensureVerified", json!({}), Some(auth_a)).await;
    assert_eq!(unverified.status, 403, "{}", unverified.text());
    assert_eq!(
        unverified.json()["error"]["json"]["message"],
        "SENSITIVE_VERIFICATION_REQUIRED"
    );

    // Email change also blocked until sensitive action is verified.
    let email_blocked = trpc_mutation(
        &addr,
        "user.update",
        json!({ "email": "alice-new@example.com" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(email_blocked.status, 403, "{}", email_blocked.text());

    // Wrong password rejected; 2FA user fails closed without bypassing 2FA.
    let wrong_sa = trpc_mutation(
        &addr,
        "sensitiveAction.verifyPassword",
        json!({ "password": "wrong" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(wrong_sa.status, 400, "{}", wrong_sa.text());

    let twofa_sa = trpc_mutation(
        &addr,
        "sensitiveAction.verifyPassword",
        json!({ "password": TEST_PASS }),
        Some(auth_2fa),
    )
    .await;
    assert_eq!(twofa_sa.status, 400, "{}", twofa_sa.text());

    // Correct password sets session.sensitive_verified_at and unblocks ensureVerified.
    let ok_sa = trpc_mutation(
        &addr,
        "sensitiveAction.verifyPassword",
        json!({ "password": NEW_PASS }),
        Some(auth_a),
    )
    .await;
    assert_eq!(ok_sa.status, 200, "{}", ok_sa.text());
    assert_eq!(ok_sa.trpc_data(), true);

    let verified_at: Option<chrono::NaiveDateTime> =
        sqlx::query_scalar(r#"SELECT "sensitive_verified_at" FROM "session" WHERE "id" = $1"#)
            .bind(&owner_a.session_id)
            .fetch_one(&pool)
            .await
            .expect("query sensitive_verified_at");
    assert!(verified_at.is_some());

    let verified = trpc_mutation(&addr, "sensitiveAction.ensureVerified", json!({}), Some(auth_a)).await;
    assert_eq!(verified.status, 200, "{}", verified.text());
    assert_eq!(verified.trpc_data(), true);

    // Rate limit check on member-a (5 attempts then TOO_MANY_REQUESTS).
    for _ in 0..5 {
        let r = trpc_mutation(
            &addr,
            "sensitiveAction.verifyPassword",
            json!({ "password": "bad-guess" }),
            Some(auth_member_a),
        )
        .await;
        assert_eq!(r.status, 400, "{}", r.text());
    }
    let rl = trpc_mutation(
        &addr,
        "sensitiveAction.verifyPassword",
        json!({ "password": TEST_PASS }),
        Some(auth_member_a),
    )
    .await;
    assert_eq!(rl.status, 429, "expected 429 rate limit: {}", rl.text());

    // -------------------------------------------------------------------------
    // 4. Registry router (7 procedures)
    // -------------------------------------------------------------------------
    let member_reg = trpc_query(&addr, "registry.all", None, Some(auth_member_a)).await;
    assert_eq!(member_reg.status, 403, "{}", member_reg.text());

    let reg_secret = "super-secret-registry-pat-987654321";
    let reg_create = trpc_mutation(
        &addr,
        "registry.create",
        json!({
            "registryName": "GHCR Prod",
            "username": "octocat",
            "password": reg_secret,
            "registryUrl": "ghcr.io",
            "registryType": "cloud",
            "imagePrefix": "acme"
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(reg_create.status, 200, "{}", reg_create.text());
    assert!(
        reg_create.trpc_data().get("password").is_none(),
        "registry.create must never return password"
    );
    assert!(!reg_create.text().contains(reg_secret));
    let reg_id = reg_create.trpc_data()["registryId"]
        .as_str()
        .expect("registryId")
        .to_owned();

    // Verify encrypted enc:v1: stored in Postgres!
    let db_password: String =
        sqlx::query_scalar(r#"SELECT "password" FROM "registry" WHERE "registryId" = $1"#)
            .bind(&reg_id)
            .fetch_one(&pool)
            .await
            .expect("query registry password");
    assert!(
        db_password.starts_with(ENCRYPTION_PREFIX),
        "expected enc:v1: prefix, got {db_password:?}"
    );
    assert_ne!(db_password, reg_secret);
    assert_eq!(services.cipher.decrypt(&db_password).unwrap(), reg_secret);

    // registry.all and registry.one must omit password completely (no plaintext, no ciphertext).
    let reg_all = trpc_query(&addr, "registry.all", None, Some(auth_a)).await;
    assert_eq!(reg_all.status, 200, "{}", reg_all.text());
    let reg_all_data = reg_all.trpc_data();
    let reg_all_arr = reg_all_data.as_array().unwrap();
    assert_eq!(reg_all_arr.len(), 1);
    assert!(reg_all_arr[0].get("password").is_none());
    assert!(!reg_all.text().contains(reg_secret));
    assert!(!reg_all.text().contains(ENCRYPTION_PREFIX));

    let reg_one = trpc_query(
        &addr,
        "registry.one",
        Some(json!({ "registryId": reg_id })),
        Some(auth_a),
    )
    .await;
    assert_eq!(reg_one.status, 200, "{}", reg_one.text());
    assert!(reg_one.trpc_data().get("password").is_none());
    assert!(!reg_one.text().contains(reg_secret));
    assert!(!reg_one.text().contains(ENCRYPTION_PREFIX));

    // Cross-org denial on registry.one, update, remove, testRegistryById.
    let reg_one_cross = trpc_query(
        &addr,
        "registry.one",
        Some(json!({ "registryId": reg_id })),
        Some(auth_b),
    )
    .await;
    assert_eq!(reg_one_cross.status, 403, "{}", reg_one_cross.text());
    assert!(!reg_one_cross.text().contains("GHCR Prod"));

    let reg_upd_cross = trpc_mutation(
        &addr,
        "registry.update",
        json!({ "registryId": reg_id, "registryName": "Hijacked" }),
        Some(auth_b),
    )
    .await;
    assert_eq!(reg_upd_cross.status, 403, "{}", reg_upd_cross.text());

    let reg_rm_cross = trpc_mutation(
        &addr,
        "registry.remove",
        json!({ "registryId": reg_id }),
        Some(auth_b),
    )
    .await;
    assert_eq!(reg_rm_cross.status, 403, "{}", reg_rm_cross.text());

    let reg_test_cross = trpc_mutation(
        &addr,
        "registry.testRegistryById",
        json!({ "registryId": reg_id }),
        Some(auth_b),
    )
    .await;
    assert_eq!(reg_test_cross.status, 403, "{}", reg_test_cross.text());

    // Cannot pass another org's serverId to testRegistry.
    let reg_cross_srv = trpc_mutation(
        &addr,
        "registry.testRegistry",
        json!({
            "registryUrl": "ghcr.io",
            "username": "u",
            "password": "p",
            "registryType": "cloud",
            "serverId": "srv-org-b"
        }),
        Some(auth_a),
    )
    .await;
    assert!(
        reg_cross_srv.status == 403 || reg_cross_srv.status == 404,
        "expected cross-org server denial, got {}: {}",
        reg_cross_srv.status,
        reg_cross_srv.text()
    );

    // SSRF & shell injection validation on testRegistry.
    for blocked in [
        "ghcr.io;id",
        "169.254.169.254",
        "169.254.170.2:80",
        "100.100.100.200",
        "2852039166",
        "0xa9fea9fe",
        "0251.0376.0251.0376",
        "metadata.google.internal",
        "0.0.0.0:5000",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
    ] {
        let bad = trpc_mutation(
            &addr,
            "registry.testRegistry",
            json!({
                "registryUrl": blocked,
                "username": "u",
                "password": "p",
                "registryType": "cloud"
            }),
            Some(auth_a),
        )
        .await;
        assert_eq!(
            bad.status, 400,
            "expected 400 for blocked url {blocked:?}, got {}: {}",
            bad.status,
            bad.text()
        );
    }

    // DNS failure must fail closed with 400 (never silently proceed to Docker login).
    let dns_fail = trpc_mutation(
        &addr,
        "registry.testRegistry",
        json!({
            "registryUrl": "registry.nonexistent.invalid:5000",
            "username": "u",
            "password": "p",
            "registryType": "cloud"
        }),
        Some(auth_a),
    )
    .await;
    assert_eq!(dns_fail.status, 400, "{}", dns_fail.text());
    assert!(
        dns_fail.text().to_ascii_lowercase().contains("resolve"),
        "expected fail-closed DNS resolution error, got {}",
        dns_fail.text()
    );

    // RFC1918 and Tailscale CGNAT addresses are NOT SSRF-blocked; they fail gracefully without Docker.
    for allowed in ["10.0.0.5:5000", "100.64.0.10:5000"] {
        let res = trpc_mutation(
            &addr,
            "registry.testRegistry",
            json!({
                "registryUrl": allowed,
                "username": "u",
                "password": "super-secret-inline-pw",
                "registryType": "cloud"
            }),
            Some(auth_a),
        )
        .await;
        assert_eq!(res.status, 400, "{}", res.text());
        assert!(
            res.text().to_ascii_lowercase().contains("docker"),
            "expected graceful Docker unavailable error for {allowed}, got {}",
            res.text()
        );
        assert!(!res.text().contains("super-secret-inline-pw"));
    }

    // testRegistryById decrypts in memory and never leaks secret in error message.
    let test_by_id = trpc_mutation(
        &addr,
        "registry.testRegistryById",
        json!({ "registryId": reg_id }),
        Some(auth_a),
    )
    .await;
    assert_eq!(test_by_id.status, 400, "{}", test_by_id.text());
    assert!(!test_by_id.text().contains(reg_secret));
    assert!(!test_by_id.text().contains(ENCRYPTION_PREFIX));

    // registry.update without password keeps existing encrypted password intact.
    let upd_reg = trpc_mutation(
        &addr,
        "registry.update",
        json!({ "registryId": reg_id, "registryName": "GHCR Prod v2" }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_reg.status, 200, "{}", upd_reg.text());
    assert_eq!(upd_reg.trpc_data(), true);

    let db_pw_after: String =
        sqlx::query_scalar(r#"SELECT "password" FROM "registry" WHERE "registryId" = $1"#)
            .bind(&reg_id)
            .fetch_one(&pool)
            .await
            .expect("query pw after update");
    assert_eq!(db_pw_after, db_password);

    // registry.update with new password re-encrypts with enc:v1:.
    let new_reg_secret = "rotated-registry-pat-555";
    let upd_reg_pw = trpc_mutation(
        &addr,
        "registry.update",
        json!({ "registryId": reg_id, "password": new_reg_secret }),
        Some(auth_a),
    )
    .await;
    assert_eq!(upd_reg_pw.status, 200, "{}", upd_reg_pw.text());
    let db_pw_rotated: String =
        sqlx::query_scalar(r#"SELECT "password" FROM "registry" WHERE "registryId" = $1"#)
            .bind(&reg_id)
            .fetch_one(&pool)
            .await
            .expect("query rotated pw");
    assert!(db_pw_rotated.starts_with(ENCRYPTION_PREFIX));
    assert_eq!(services.cipher.decrypt(&db_pw_rotated).unwrap(), new_reg_secret);

    // registry.remove omits password and deletes row.
    let rm_reg = trpc_mutation(
        &addr,
        "registry.remove",
        json!({ "registryId": reg_id }),
        Some(auth_a),
    )
    .await;
    assert_eq!(rm_reg.status, 200, "{}", rm_reg.text());
    assert!(rm_reg.trpc_data().get("password").is_none());
    assert!(!rm_reg.text().contains(new_reg_secret));

    let count_after: i64 =
        sqlx::query_scalar(r#"SELECT count(*) FROM "registry" WHERE "registryId" = $1"#)
            .bind(&reg_id)
            .fetch_one(&pool)
            .await
            .expect("count registry");
    assert_eq!(count_after, 0);

    // Verify all 34 Batch A procedures are registered in build_trpc_router.
    let router = build_trpc_router(Arc::clone(&services));
    let paths = router.registered_paths();
    let expected_batch_a = [
        "organization.active",
        "organization.all",
        "organization.allInvitations",
        "organization.create",
        "organization.delete",
        "organization.inviteMember",
        "organization.one",
        "organization.removeInvitation",
        "organization.setDefault",
        "organization.signInCompliance",
        "organization.update",
        "organization.updateMemberRole",
        "organization.updateSensitiveActionVerification",
        "organization.updateSignInRequirement",
        "registry.all",
        "registry.create",
        "registry.one",
        "registry.remove",
        "registry.testRegistry",
        "registry.testRegistryById",
        "registry.update",
        "sensitiveAction.ensureVerified",
        "sensitiveAction.methods",
        "sensitiveAction.verifyPassword",
        "user.all",
        "user.checkUserOrganizations",
        "user.createApiKey",
        "user.deleteApiKey",
        "user.get",
        "user.getPermissions",
        "user.hasPassword",
        "user.haveRootAccess",
        "user.one",
        "user.update",
    ];
    for proc_name in expected_batch_a {
        assert!(
            paths.contains(&proc_name),
            "expected Batch A procedure {proc_name} to be registered, got: {paths:?}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn test_api_core_a_against_postgres16() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL").map(|v| v.trim().to_owned()) else {
        eprintln!("skipping api_core_a: TEST_DATABASE_URL is not set");
        return;
    };
    if admin_url.is_empty() {
        eprintln!("skipping api_core_a: TEST_DATABASE_URL is empty");
        return;
    }

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let teardown_pool = pool.clone();
    let res = tokio::spawn(run_all_tests(pool)).await;
    teardown_temp_db(&admin_url, &db_name, teardown_pool).await;
    if let Err(err) = res {
        std::panic::resume_unwind(err.into_panic());
    }
}
