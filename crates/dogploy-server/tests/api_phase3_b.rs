use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post, put};
use axum::{Json, Router};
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

const TEST_SECRET: &str = "api-phase3-b-test-secret-do-not-use-0123456789abcdef0123456789";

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
    let db_name = format!("dogploy_api_p3b_{}_{}", std::process::id(), nanos);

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
    let paths = BasePaths::new(std::env::temp_dir().join("dogploy-test-phase3b"));
    let queue = DeploymentQueue::new(
        Arc::new(|_| 2),
        Arc::new(|_| Box::pin(async { Ok(()) })),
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
    let addr = listener.local_addr().expect("addr");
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

async fn raw_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        addr.port()
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write headers");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_owned())
}

async fn trpc_query(
    addr: std::net::SocketAddr,
    proc: &str,
    cookie: &str,
    input: Option<Value>,
) -> (u16, Value) {
    let path = match input {
        Some(v) => format!(
            "/api/trpc/{proc}?input={}",
            urlencoding::encode(&json!({ "json": v }).to_string())
        ),
        None => format!("/api/trpc/{proc}"),
    };
    let (status, body) = raw_http(addr, "GET", &path, Some(cookie), None).await;
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    (status, parsed)
}

async fn trpc_mutate(
    addr: std::net::SocketAddr,
    proc: &str,
    cookie: &str,
    input: Value,
) -> (u16, Value) {
    let path = format!("/api/trpc/{proc}");
    let wrapped = json!({ "json": input });
    let (status, body) = raw_http(addr, "POST", &path, Some(cookie), Some(&wrapped.to_string())).await;
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    (status, parsed)
}

struct SeededUser {
    cookie: String,
    session_id: String,
    org_id: String,
}

async fn seed_user_and_org(
    pool: &PgPool,
    suffix: &str,
    role: &str,
    existing_org: Option<&str>,
    sensitive_verified: bool,
) -> SeededUser {
    let user_id = format!("usr_{suffix}");
    let email = format!("{suffix}@example.com");
    let now = Utc::now().naive_utc();
    let hash = hash_password("TestPassword123!").expect("hash");

    let now_rfc3339 = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "user" ("id", "firstName", "lastName", "email", "email_verified", "role", "createdAt", "created_at", "updated_at")
           VALUES ($1, $2, 'Test', $3, true, 'user', $4, $5, $5)"#,
    )
    .bind(&user_id)
    .bind(suffix)
    .bind(&email)
    .bind(&now_rfc3339)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert user");

    let org_id = match existing_org {
        Some(id) => id.to_owned(),
        None => {
            let oid = format!("org_{suffix}");
            sqlx::query(
                r#"INSERT INTO "organization" ("id", "name", "created_at", "owner_id", "require_sensitive_action_verification")
                   VALUES ($1, $2, $3, $4, true)"#,
            )
            .bind(&oid)
            .bind(format!("Org {suffix}"))
            .bind(now)
            .bind(&user_id)
            .execute(pool)
            .await
            .expect("insert org");
            oid
        }
    };

    sqlx::query(
        r#"INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
           VALUES ($1, $2, 'credential', $2, $3, $4, $4)"#,
    )
    .bind(format!("acc_{suffix}"))
    .bind(&user_id)
    .bind(&hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert account");

    sqlx::query(
        r#"INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
           VALUES ($1, $2, $3, $4, $5, true)"#,
    )
    .bind(format!("mem_{suffix}"))
    .bind(&org_id)
    .bind(&user_id)
    .bind(role)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert member");

    let session_id = format!("ses_{suffix}");
    let raw_token = format!("tok_{suffix}");
    let session_created = if sensitive_verified {
        now
    } else {
        now - Duration::hours(1)
    };
    let verified_at = sensitive_verified.then_some(now);
    sqlx::query(
        r#"INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id", "sensitive_verified_at")
           VALUES ($1, $2, $3, $4, $4, $5, $6, $7)"#,
    )
    .bind(&session_id)
    .bind(now + Duration::hours(2))
    .bind(&raw_token)
    .bind(session_created)
    .bind(&user_id)
    .bind(&org_id)
    .bind(verified_at)
    .execute(pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(&raw_token, TEST_SECRET);
    SeededUser {
        cookie: format!("{SESSION_COOKIE_NAME}={signed}"),
        session_id,
        org_id,
    }
}

fn trpc_data(body: &Value) -> &Value {
    &body["result"]["data"]["json"]
}

fn trpc_error_code(body: &Value) -> &str {
    body["error"]["json"]["data"]["code"].as_str().unwrap_or("")
}

// ---------------------------------------------------------------------------
// Local mock Cloudflare DNS API server
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockCfState {
    records: Vec<Value>,
    last_auth: Option<String>,
}

async fn spawn_mock_cloudflare() -> (std::net::SocketAddr, Arc<Mutex<MockCfState>>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Mutex::new(MockCfState {
        records: vec![json!({
            "id": "rec_1",
            "type": "A",
            "name": "app.example.com",
            "content": "1.2.3.4",
            "ttl": 300,
            "proxied": true
        })],
        last_auth: None,
    }));

    let app = Router::new()
        .route(
            "/zones",
            get(|headers: HeaderMap, State(st): State<Arc<Mutex<MockCfState>>>| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let mut guard = st.lock().unwrap();
                guard.last_auth = auth.clone();
                if auth.as_deref() != Some("Bearer cf-secret-token-xyz") {
                    return (
                        axum::http::StatusCode::UNAUTHORIZED,
                        Json(json!({ "success": false, "errors": [{ "code": 10000, "message": "Invalid token" }], "result": null })),
                    );
                }
                (
                    axum::http::StatusCode::OK,
                    Json(json!({
                        "success": true,
                        "errors": [],
                        "result": [{ "id": "zone_123", "name": "example.com" }]
                    })),
                )
            }),
        )
        .route(
            "/zones/{zone_id}/dns_records",
            get(
                |Path(_zone_id): Path<String>,
                 Query(params): Query<HashMap<String, String>>,
                 State(st): State<Arc<Mutex<MockCfState>>>| async move {
                    let guard = st.lock().unwrap();
                    let filtered: Vec<Value> = guard
                        .records
                        .iter()
                        .filter(|r| {
                            if let Some(t) = params.get("type") {
                                if r["type"].as_str() != Some(t.as_str()) {
                                    return false;
                                }
                            }
                            if let Some(n) = params.get("name") {
                                if r["name"].as_str() != Some(n.as_str()) {
                                    return false;
                                }
                            }
                            true
                        })
                        .cloned()
                        .collect();
                    Json(json!({ "success": true, "errors": [], "result": filtered }))
                },
            )
            .post(
                |Path(_zone_id): Path<String>,
                 State(st): State<Arc<Mutex<MockCfState>>>,
                 Json(payload): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let id = format!("rec_{}", guard.records.len() + 1);
                    let mut rec = payload;
                    rec["id"] = json!(id);
                    guard.records.push(rec.clone());
                    Json(json!({ "success": true, "errors": [], "result": rec }))
                },
            ),
        )
        .route(
            "/zones/{zone_id}/dns_records/{record_id}",
            put(
                |Path((_zone_id, record_id)): Path<(String, String)>,
                 State(st): State<Arc<Mutex<MockCfState>>>,
                 Json(payload): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    if let Some(r) = guard.records.iter_mut().find(|r| r["id"] == record_id) {
                        let mut updated = payload;
                        updated["id"] = json!(record_id);
                        *r = updated.clone();
                        return Json(json!({ "success": true, "errors": [], "result": updated }));
                    }
                    Json(json!({ "success": false, "errors": [{ "code": 81044, "message": "Record not found" }], "result": null }))
                },
            )
            .delete(
                |Path((_zone_id, record_id)): Path<(String, String)>,
                 State(st): State<Arc<Mutex<MockCfState>>>| async move {
                    let mut guard = st.lock().unwrap();
                    guard.records.retain(|r| r["id"] != record_id);
                    Json(json!({ "success": true, "errors": [], "result": { "id": record_id } }))
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock cf");
    let addr = listener.local_addr().expect("mock cf addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, state, handle)
}

#[tokio::test]
async fn dns_provider_crud_encryption_ssrf_rbac_and_cloudflare_roundtrip() {
    let admin_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;
    let (cf_addr, _cf_state, cf_handle) = spawn_mock_cloudflare().await;
    let cf_base_url = format!("http://127.0.0.1:{}", cf_addr.port());

    let owner_a = seed_user_and_org(&pool, "dns_own_a", "owner", None, true).await;
    let unverified_a =
        seed_user_and_org(&pool, "dns_unv_a", "admin", Some(&owner_a.org_id), false).await;
    let member_a =
        seed_user_and_org(&pool, "dns_mem_a", "member", Some(&owner_a.org_id), true).await;
    let owner_b = seed_user_and_org(&pool, "dns_own_b", "owner", None, true).await;

    let _keep_session_id = &unverified_a.session_id;

    // 1. Sensitive verification enforced on create
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.create",
        &unverified_a.cookie,
        json!({
            "name": "unverified-cf",
            "config": { "providerType": "cloudflare", "apiToken": "tok-secret" }
        }),
    )
    .await;
    assert_eq!(st, 403, "unverified create: {body}");

    // 2. Member RBAC denied on create & all
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.create",
        &member_a.cookie,
        json!({
            "name": "member-cf",
            "config": { "providerType": "cloudflare", "apiToken": "tok-secret" }
        }),
    )
    .await;
    assert_eq!(st, 403, "member create: {body}");
    assert_eq!(trpc_error_code(&body), "FORBIDDEN");

    let (st, body) = trpc_query(server.addr, "dnsProvider.all", &member_a.cookie, None).await;
    assert_eq!(st, 403, "member all: {body}");

    // 3. SSRF rejection on create & testConnection
    for blocked in [
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://[64:ff9b::169.254.169.254]/",
        "http://2852039166/",
    ] {
        let (st, body) = trpc_mutate(
            server.addr,
            "dnsProvider.create",
            &owner_a.cookie,
            json!({
                "name": "ssrf-test",
                "config": {
                    "providerType": "cloudflare",
                    "apiToken": "tok-secret",
                    "apiBaseUrl": blocked
                }
            }),
        )
        .await;
        assert_eq!(st, 400, "create SSRF {blocked}: {body}");

        let (st, body) = trpc_mutate(
            server.addr,
            "dnsProvider.testConnection",
            &owner_a.cookie,
            json!({
                "config": {
                    "providerType": "cloudflare",
                    "apiToken": "tok-secret",
                    "apiBaseUrl": blocked
                }
            }),
        )
        .await;
        assert_eq!(st, 400, "testConnection SSRF {blocked}: {body}");
    }

    // 4. Create Cloudflare provider pointing to local mock server
    let secret_token = "cf-secret-token-xyz";
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.create",
        &owner_a.cookie,
        json!({
            "name": "primary-cf",
            "config": {
                "providerType": "cloudflare",
                "apiToken": secret_token,
                "apiBaseUrl": cf_base_url
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "create cf: {body}");
    let created = trpc_data(&body);
    let provider_id = created["dnsProviderId"].as_str().expect("id").to_owned();
    assert_eq!(created["config"]["apiToken"].as_str(), Some("********"));
    assert!(!body.to_string().contains(secret_token));
    assert!(!body.to_string().contains("enc:v1:"));

    // 5. Verify DB stores encrypted ciphertext (enc:v1:) and NOT plaintext
    let stored_config: Value = sqlx::query_scalar(
        r#"SELECT "config" FROM "dns_provider" WHERE "dnsProviderId" = $1"#,
    )
    .bind(&provider_id)
    .fetch_one(&pool)
    .await
    .expect("select config");
    let enc_str = stored_config["__enc"].as_str().expect("__enc string");
    assert!(enc_str.starts_with("enc:v1:"), "expected enc:v1: got {enc_str}");
    assert!(!stored_config.to_string().contains(secret_token));

    // 6. Duplicate name CONFLICT
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.create",
        &owner_a.cookie,
        json!({
            "name": "primary-cf",
            "config": { "providerType": "cloudflare", "apiToken": "other-tok" }
        }),
    )
    .await;
    assert_eq!(st, 409, "duplicate name: {body}");

    // 7. all & one return masked secret only
    let (st, body) = trpc_query(server.addr, "dnsProvider.all", &owner_a.cookie, None).await;
    assert_eq!(st, 200, "all: {body}");
    assert_eq!(trpc_data(&body).as_array().unwrap().len(), 1);
    assert!(!body.to_string().contains(secret_token));
    assert!(!body.to_string().contains("enc:v1:"));

    let (st, body) = trpc_query(
        server.addr,
        "dnsProvider.one",
        &owner_a.cookie,
        Some(json!({ "dnsProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 200, "one: {body}");
    assert_eq!(trpc_data(&body)["config"]["apiToken"].as_str(), Some("********"));
    assert!(!body.to_string().contains(secret_token));

    // 8. Cross-org NOT_FOUND on all ID-bearing procedures
    let (st, body) = trpc_query(
        server.addr,
        "dnsProvider.one",
        &owner_b.cookie,
        Some(json!({ "dnsProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 404, "cross-org one: {body}");
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.update",
        &owner_b.cookie,
        json!({ "dnsProviderId": provider_id, "name": "hijack" }),
    )
    .await;
    assert_eq!(st, 404, "cross-org update: {body}");
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.remove",
        &owner_b.cookie,
        json!({ "dnsProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 404, "cross-org remove: {body}");
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.testConnection",
        &owner_b.cookie,
        json!({ "dnsProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 404, "cross-org testConnection: {body}");
    let (st, body) = trpc_query(
        server.addr,
        "dnsProvider.listZones",
        &owner_b.cookie,
        Some(json!({ "dnsProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 404, "cross-org listZones: {body}");
    let (st, body) = trpc_query(
        server.addr,
        "dnsProvider.listRecords",
        &owner_b.cookie,
        Some(json!({ "dnsProviderId": provider_id, "zoneId": "zone_123" })),
    )
    .await;
    assert_eq!(st, 404, "cross-org listRecords: {body}");
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.createRecord",
        &owner_b.cookie,
        json!({ "dnsProviderId": provider_id, "zoneId": "zone_123", "type": "A", "name": "x.example.com", "content": "1.1.1.1" }),
    )
    .await;
    assert_eq!(st, 404, "cross-org createRecord: {body}");
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.updateRecord",
        &owner_b.cookie,
        json!({ "dnsProviderId": provider_id, "zoneId": "zone_123", "recordId": "rec_1", "type": "A", "name": "x.example.com", "content": "1.1.1.1" }),
    )
    .await;
    assert_eq!(st, 404, "cross-org updateRecord: {body}");
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.deleteRecord",
        &owner_b.cookie,
        json!({ "dnsProviderId": provider_id, "zoneId": "zone_123", "recordId": "rec_1" }),
    )
    .await;
    assert_eq!(st, 404, "cross-org deleteRecord: {body}");

    // 9. Path-segment traversal rejection on zoneId / recordId
    for bad in ["../evil", "a/b", "zone?x=1", "zone%2f..", ".."] {
        let (st, body) = trpc_query(
            server.addr,
            "dnsProvider.listRecords",
            &owner_a.cookie,
            Some(json!({ "dnsProviderId": provider_id, "zoneId": bad })),
        )
        .await;
        assert_eq!(st, 400, "listRecords traversal {bad}: {body}");

        let (st, body) = trpc_mutate(
            server.addr,
            "dnsProvider.deleteRecord",
            &owner_a.cookie,
            json!({ "dnsProviderId": provider_id, "zoneId": "zone_123", "recordId": bad }),
        )
        .await;
        assert_eq!(st, 400, "deleteRecord traversal {bad}: {body}");
    }

    // 10. Mock HTTP Cloudflare roundtrip
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.testConnection",
        &owner_a.cookie,
        json!({ "dnsProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "testConnection: {body}");
    assert_eq!(trpc_data(&body), &json!(true));

    let (st, body) = trpc_query(
        server.addr,
        "dnsProvider.listZones",
        &owner_a.cookie,
        Some(json!({ "dnsProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 200, "listZones: {body}");
    assert_eq!(trpc_data(&body)[0]["id"], "zone_123");

    let (st, body) = trpc_query(
        server.addr,
        "dnsProvider.listRecords",
        &owner_a.cookie,
        Some(json!({ "dnsProviderId": provider_id, "zoneId": "zone_123" })),
    )
    .await;
    assert_eq!(st, 200, "listRecords: {body}");
    assert_eq!(trpc_data(&body).as_array().unwrap().len(), 1);

    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.createRecord",
        &owner_a.cookie,
        json!({
            "dnsProviderId": provider_id,
            "zoneId": "zone_123",
            "type": "A",
            "name": "api.example.com",
            "content": "5.6.7.8",
            "ttl": 120,
            "proxied": false
        }),
    )
    .await;
    assert_eq!(st, 200, "createRecord: {body}");
    let created_rec_id = trpc_data(&body)["id"].as_str().expect("rec id").to_owned();

    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.updateRecord",
        &owner_a.cookie,
        json!({
            "dnsProviderId": provider_id,
            "zoneId": "zone_123",
            "recordId": created_rec_id,
            "type": "A",
            "name": "api.example.com",
            "content": "9.9.9.9",
            "ttl": 300
        }),
    )
    .await;
    assert_eq!(st, 200, "updateRecord: {body}");
    assert_eq!(trpc_data(&body)["id"].as_str(), Some(created_rec_id.as_str()));

    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.deleteRecord",
        &owner_a.cookie,
        json!({
            "dnsProviderId": provider_id,
            "zoneId": "zone_123",
            "recordId": created_rec_id
        }),
    )
    .await;
    assert_eq!(st, 200, "deleteRecord: {body}");
    assert_eq!(trpc_data(&body), &json!(true));

    // 11. Update preserving masked token & renaming
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.update",
        &owner_a.cookie,
        json!({
            "dnsProviderId": provider_id,
            "name": "renamed-cf",
            "config": {
                "providerType": "cloudflare",
                "apiToken": "********",
                "apiBaseUrl": cf_base_url
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "update preserve mask: {body}");
    assert_eq!(trpc_data(&body)["name"], "renamed-cf");
    assert_eq!(trpc_data(&body)["config"]["apiToken"], "********");
    assert!(!body.to_string().contains(secret_token));

    // Confirm preserved secret still works against mock server
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.testConnection",
        &owner_a.cookie,
        json!({ "dnsProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "testConnection after masked update: {body}");

    // 12. Update rejecting mask when changing provider type
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.update",
        &owner_a.cookie,
        json!({
            "dnsProviderId": provider_id,
            "name": "renamed-cf",
            "config": {
                "providerType": "infomaniak",
                "apiToken": "********"
            }
        }),
    )
    .await;
    assert_eq!(st, 400, "mask on provider change: {body}");

    // 13. Remove enforces sensitive verification
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.remove",
        &unverified_a.cookie,
        json!({ "dnsProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 403, "unverified remove: {body}");

    // 14. Remove succeeds for verified owner
    let (st, body) = trpc_mutate(
        server.addr,
        "dnsProvider.remove",
        &owner_a.cookie,
        json!({ "dnsProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "remove: {body}");
    assert_eq!(trpc_data(&body), &json!(true));

    // Verify gone
    let (st, _) = trpc_query(
        server.addr,
        "dnsProvider.one",
        &owner_a.cookie,
        Some(json!({ "dnsProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 404);

    // Silence unused warning check on cipher
    let _ = &server.services;

    cf_handle.abort();
    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

// ===========================================================================
// vaultProvider integration tests (7 procedures)
// ===========================================================================

#[tokio::test]
async fn vault_provider_crud_encryption_ssrf_rbac_and_mock_http() {
    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping vault_provider test: TEST_DATABASE_URL not set");
        return;
    };
    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner_a = seed_user_and_org(&pool, "vault_own_a", "owner", None, true).await;
    let org_a = owner_a.org_id.clone();
    let unverified_a = seed_user_and_org(&pool, "vault_unv_a", "admin", Some(&org_a), false).await;
    let member_a = seed_user_and_org(&pool, "vault_mem_a", "member", Some(&org_a), true).await;
    let owner_b = seed_user_and_org(&pool, "vault_own_b", "owner", None, true).await;

    // Seed a project + environment in org_a for assignment & listSecretNames
    let project_id = format!("proj_{}", org_a);
    let env_id = format!("env_{}", org_a);
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "organizationId", "createdAt")
           VALUES ($1, 'VaultProj', $2, '2026-01-01T00:00:00Z')"#,
    )
    .bind(&project_id)
    .bind(&org_a)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt", "isDefault")
           VALUES ($1, 'production', $2, '2026-01-01T00:00:00Z', true)"#,
    )
    .bind(&env_id)
    .bind(&project_id)
    .execute(&pool)
    .await
    .unwrap();

    // Start mock HashiCorp Vault server
    let expected_token = "hvs.super-secret-vault-token-123";
    let vault_tok = expected_token.to_owned();
    let vault_app = Router::new()
        .route(
            "/v1/auth/token/lookup-self",
            get({
                let t = vault_tok.clone();
                move |headers: HeaderMap| {
                    let t = t.clone();
                    async move {
                        if headers.get("x-vault-token").and_then(|v| v.to_str().ok())
                            == Some(t.as_str())
                        {
                            (axum::http::StatusCode::OK, Json(json!({ "data": { "id": "ok" } })))
                        } else {
                            (
                                axum::http::StatusCode::FORBIDDEN,
                                Json(json!({ "errors": ["permission denied"] })),
                            )
                        }
                    }
                }
            }),
        )
        .route(
            "/v1/secret/metadata",
            get({
                let t = vault_tok.clone();
                move |headers: HeaderMap, Query(_q): Query<HashMap<String, String>>| {
                    let t = t.clone();
                    async move {
                        if headers.get("x-vault-token").and_then(|v| v.to_str().ok())
                            != Some(t.as_str())
                        {
                            return (
                                axum::http::StatusCode::FORBIDDEN,
                                Json(json!({ "errors": ["denied"] })),
                            );
                        }
                        (
                            axum::http::StatusCode::OK,
                            Json(json!({ "data": { "keys": ["myapp"] } })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/secret/data/myapp",
            get({
                let t = vault_tok.clone();
                move |headers: HeaderMap| {
                    let t = t.clone();
                    async move {
                        if headers.get("x-vault-token").and_then(|v| v.to_str().ok())
                            != Some(t.as_str())
                        {
                            return (
                                axum::http::StatusCode::FORBIDDEN,
                                Json(json!({ "errors": ["denied"] })),
                            );
                        }
                        (
                            axum::http::StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "data": { "DB_PASSWORD": "secret", "API_KEY": "k" }
                                }
                            })),
                        )
                    }
                }
            }),
        );
    let v_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v_url = format!("http://{}", v_listener.local_addr().unwrap());
    let v_handle = tokio::spawn(async move {
        let _ = axum::serve(v_listener, vault_app).await;
    });

    // 1. SSRF rejection on create
    for blocked in [
        "http://169.254.169.254",
        "http://100.100.100.200",
        "http://[64:ff9b::169.254.169.254]",
        "http://2852039166",
    ] {
        let (st, body) = trpc_mutate(
            server.addr,
            "vaultProvider.create",
            &owner_a.cookie,
            json!({
                "name": "ssrf-vault",
                "config": {
                    "providerType": "hashicorp",
                    "url": blocked,
                    "token": "tok",
                    "mount": "secret"
                },
                "assignments": []
            }),
        )
        .await;
        assert_eq!(st, 400, "SSRF must reject {blocked}: {body}");
    }

    // 2. Member RBAC FORBIDDEN on create
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.create",
        &member_a.cookie,
        json!({
            "name": "mem-vault",
            "config": {
                "providerType": "hashicorp",
                "url": v_url,
                "token": expected_token,
                "mount": "secret"
            },
            "assignments": []
        }),
    )
    .await;
    assert_eq!(st, 403, "member create forbidden: {body}");

    // 3. Unverified sensitive action FORBIDDEN on create
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.create",
        &unverified_a.cookie,
        json!({
            "name": "unv-vault",
            "config": {
                "providerType": "hashicorp",
                "url": v_url,
                "token": expected_token,
                "mount": "secret"
            },
            "assignments": []
        }),
    )
    .await;
    assert_eq!(st, 403, "unverified create forbidden: {body}");

    // 4. Create succeeds, encrypts at rest, and masks token in response
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.create",
        &owner_a.cookie,
        json!({
            "name": "prod-vault",
            "config": {
                "providerType": "hashicorp",
                "url": v_url,
                "token": expected_token,
                "mount": "secret"
            },
            "assignments": [{ "projectId": project_id, "environmentIds": [env_id] }]
        }),
    )
    .await;
    assert_eq!(st, 200, "vault create: {body}");
    let created = trpc_data(&body);
    let provider_id = created["vaultProviderId"].as_str().unwrap().to_owned();
    assert_eq!(created["config"]["token"], "********");
    assert!(!body.to_string().contains(expected_token));

    // Verify encrypted at rest in Postgres
    let raw_cfg: Value = sqlx::query_scalar(
        r#"SELECT "config" FROM "vault_provider" WHERE "vaultProviderId" = $1"#,
    )
    .bind(&provider_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let enc_str = raw_cfg["__enc"].as_str().unwrap();
    assert!(enc_str.starts_with("enc:v1:"), "must use enc:v1: prefix: {enc_str}");
    assert!(!raw_cfg.to_string().contains(expected_token));

    // 5. all & one mask token and hide enc:v1:
    let (st, body) = trpc_query(server.addr, "vaultProvider.all", &owner_a.cookie, None).await;
    assert_eq!(st, 200, "vault all: {body}");
    assert_eq!(trpc_data(&body)[0]["config"]["token"], "********");
    assert!(!body.to_string().contains("enc:v1:"));
    assert!(!body.to_string().contains(expected_token));

    let (st, body) = trpc_query(
        server.addr,
        "vaultProvider.one",
        &owner_a.cookie,
        Some(json!({ "vaultProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 200, "vault one: {body}");
    assert_eq!(trpc_data(&body)["config"]["token"], "********");

    // 6. Cross-org NOT_FOUND
    let (st, _) = trpc_query(
        server.addr,
        "vaultProvider.one",
        &owner_b.cookie,
        Some(json!({ "vaultProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 404, "cross-org one must be NOT_FOUND");

    // 7. testConnection succeeds against mock HashiCorp Vault
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.testConnection",
        &owner_a.cookie,
        json!({ "vaultProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "vault testConnection: {body}");
    assert_eq!(trpc_data(&body), &json!(true));

    // 8. listSecretNames succeeds against mock HashiCorp Vault
    let (st, body) = trpc_query(
        server.addr,
        "vaultProvider.listSecretNames",
        &owner_a.cookie,
        Some(json!({
            "vaultProviderId": provider_id,
            "projectId": project_id,
            "environmentId": env_id
        })),
    )
    .await;
    assert_eq!(st, 200, "vault listSecretNames: {body}");
    let names: Vec<String> = serde_json::from_value(trpc_data(&body).clone()).unwrap();
    assert!(names.contains(&"myapp:DB_PASSWORD".to_owned()), "got {names:?}");
    assert!(names.contains(&"myapp:API_KEY".to_owned()), "got {names:?}");

    // 9. Update preserves masked token and renames provider
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.update",
        &owner_a.cookie,
        json!({
            "vaultProviderId": provider_id,
            "name": "prod-vault-renamed",
            "config": {
                "providerType": "hashicorp",
                "url": v_url,
                "token": "********",
                "mount": "secret"
            },
            "assignments": [{ "projectId": project_id, "environmentIds": [env_id] }]
        }),
    )
    .await;
    assert_eq!(st, 200, "vault update: {body}");
    assert_eq!(trpc_data(&body)["name"], "prod-vault-renamed");
    assert_eq!(trpc_data(&body)["config"]["token"], "********");

    // 10. Remove enforces sensitive verification
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.remove",
        &unverified_a.cookie,
        json!({ "vaultProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 403, "unverified remove forbidden: {body}");

    // 11. Remove succeeds
    let (st, body) = trpc_mutate(
        server.addr,
        "vaultProvider.remove",
        &owner_a.cookie,
        json!({ "vaultProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "vault remove: {body}");
    assert_eq!(trpc_data(&body), &json!(true));

    v_handle.abort();
    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

// ===========================================================================
// telemetryProvider integration tests (11 procedures)
// ===========================================================================

#[tokio::test]
async fn telemetry_provider_crud_encryption_ssrf_rbac_and_mock_http() {
    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping telemetry_provider test: TEST_DATABASE_URL not set");
        return;
    };
    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner_a = seed_user_and_org(&pool, "tel_own_a", "owner", None, true).await;
    let org_a = owner_a.org_id.clone();
    let unverified_a = seed_user_and_org(&pool, "tel_unv_a", "admin", Some(&org_a), false).await;
    let member_a = seed_user_and_org(&pool, "tel_mem_a", "member", Some(&org_a), true).await;
    let owner_b = seed_user_and_org(&pool, "tel_own_b", "owner", None, true).await;

    // Mock Loki push server
    let loki_app = Router::new().route(
        "/loki/api/v1/push",
        post(|| async { (axum::http::StatusCode::NO_CONTENT, "") }),
    );
    let l_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l_url = format!("http://{}", l_listener.local_addr().unwrap());
    let l_handle = tokio::spawn(async move {
        let _ = axum::serve(l_listener, loki_app).await;
    });

    // 1. availableTypes returns all 9 adapters
    let (st, body) = trpc_query(
        server.addr,
        "telemetryProvider.availableTypes",
        &owner_a.cookie,
        None,
    )
    .await;
    assert_eq!(st, 200, "availableTypes: {body}");
    let types = trpc_data(&body).as_array().unwrap();
    assert_eq!(types.len(), 9, "expected 9 telemetry types");

    // 2. SSRF rejection on create
    for blocked in [
        "http://169.254.169.254",
        "http://100.100.100.200",
        "http://[64:ff9b::169.254.169.254]",
        "http://2852039166",
    ] {
        let (st, body) = trpc_mutate(
            server.addr,
            "telemetryProvider.create",
            &owner_a.cookie,
            json!({
                "name": "ssrf-loki",
                "providerType": "loki",
                "signals": ["logs"],
                "endpoint": blocked,
                "apiKey": "secret-loki-key"
            }),
        )
        .await;
        assert_eq!(st, 400, "SSRF must reject {blocked}: {body}");
    }

    // 3. Member RBAC FORBIDDEN on all & create
    let (st, _) = trpc_query(server.addr, "telemetryProvider.all", &member_a.cookie, None).await;
    assert_eq!(st, 403, "member all forbidden");
    let (st, _) = trpc_mutate(
        server.addr,
        "telemetryProvider.create",
        &member_a.cookie,
        json!({
            "name": "mem-loki",
            "providerType": "loki",
            "signals": ["logs"],
            "endpoint": l_url
        }),
    )
    .await;
    assert_eq!(st, 403, "member create forbidden");

    // 4. Unverified sensitive action FORBIDDEN on create
    let (st, _) = trpc_mutate(
        server.addr,
        "telemetryProvider.create",
        &unverified_a.cookie,
        json!({
            "name": "unv-loki",
            "providerType": "loki",
            "signals": ["logs"],
            "endpoint": l_url
        }),
    )
    .await;
    assert_eq!(st, 403, "unverified create forbidden");

    // 5. Create succeeds, encrypts endpoint/apiKey/apiSecret/extraConfig at rest, omits credentials in response
    let secret_key = "loki-super-secret-token";
    let (st, body) = trpc_mutate(
        server.addr,
        "telemetryProvider.create",
        &owner_a.cookie,
        json!({
            "name": "prod-loki",
            "providerType": "loki",
            "signals": ["logs"],
            "endpoint": l_url,
            "apiKey": secret_key,
            "extraConfig": { "username": "tenant-user", "tenantId": "t1" }
        }),
    )
    .await;
    assert_eq!(st, 200, "telemetry create: {body}");
    let created = trpc_data(&body);
    let provider_id = created["telemetryProviderId"].as_str().unwrap().to_owned();
    assert!(created.get("endpoint").is_none());
    assert!(created.get("apiKey").is_none());
    assert!(created.get("apiSecret").is_none());
    assert!(!body.to_string().contains(secret_key));
    assert!(!body.to_string().contains("enc:v1:"));

    // Verify encrypted at rest in Postgres
    let row: (Option<String>, Option<String>, Option<Value>) = sqlx::query_as(
        r#"SELECT "endpoint", "apiKey", "extraConfig" FROM "telemetryProvider" WHERE "telemetryProviderId" = $1"#,
    )
    .bind(&provider_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(row.0.as_deref().unwrap().starts_with("enc:v1:"));
    assert!(row.1.as_deref().unwrap().starts_with("enc:v1:"));
    assert!(row.2.as_ref().unwrap()["__enc"].as_str().unwrap().starts_with("enc:v1:"));

    // 6. Cross-org NOT_FOUND
    let (st, _) = trpc_query(
        server.addr,
        "telemetryProvider.one",
        &owner_b.cookie,
        Some(json!({ "telemetryProviderId": provider_id })),
    )
    .await;
    assert_eq!(st, 404, "cross-org one must be NOT_FOUND");

    // 7. testConnection & testConnectionById against mock Loki
    let (st, body) = trpc_mutate(
        server.addr,
        "telemetryProvider.testConnection",
        &owner_a.cookie,
        json!({
            "providerType": "loki",
            "signals": ["logs"],
            "endpoint": l_url,
            "apiKey": secret_key
        }),
    )
    .await;
    assert_eq!(st, 200, "testConnection: {body}");
    assert_eq!(trpc_data(&body)["success"], true);

    let (st, body) = trpc_mutate(
        server.addr,
        "telemetryProvider.testConnectionById",
        &owner_a.cookie,
        json!({ "telemetryProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "testConnectionById: {body}");
    assert_eq!(trpc_data(&body)["success"], true);

    // 8. Update preserves omitted credentials
    let (st, body) = trpc_mutate(
        server.addr,
        "telemetryProvider.update",
        &owner_a.cookie,
        json!({
            "telemetryProviderId": provider_id,
            "name": "prod-loki-v2"
        }),
    )
    .await;
    assert_eq!(st, 200, "telemetry update: {body}");
    assert_eq!(trpc_data(&body)["name"], "prod-loki-v2");
    assert_eq!(trpc_data(&body)["reapplied"], false);
    assert!(trpc_data(&body).get("apiKey").is_none());

    // 8b. deployOnServer honestly reports NOT_IMPLEMENTED instead of faking success
    let (st, body) = trpc_mutate(
        server.addr,
        "telemetryProvider.deployOnServer",
        &owner_a.cookie,
        json!({ "providerIds": [provider_id] }),
    )
    .await;
    assert_eq!(st, 501, "deployOnServer must return NOT_IMPLEMENTED: {body}");

    // 9. serverStatus returns local entry
    let (st, body) = trpc_query(
        server.addr,
        "telemetryProvider.serverStatus",
        &owner_a.cookie,
        None,
    )
    .await;
    assert_eq!(st, 200, "serverStatus: {body}");
    assert!(!trpc_data(&body).as_array().unwrap().is_empty());

    // 10. Remove enforces sensitive verification
    let (st, _) = trpc_mutate(
        server.addr,
        "telemetryProvider.remove",
        &unverified_a.cookie,
        json!({ "telemetryProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 403, "unverified remove forbidden");

    // 11. Remove succeeds and omits credentials
    let (st, body) = trpc_mutate(
        server.addr,
        "telemetryProvider.remove",
        &owner_a.cookie,
        json!({ "telemetryProviderId": provider_id }),
    )
    .await;
    assert_eq!(st, 200, "telemetry remove: {body}");
    assert!(trpc_data(&body).get("apiKey").is_none());
    assert!(!body.to_string().contains(secret_key));

    l_handle.abort();
    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn ownership_transfer_lifecycle_rbac_and_atomic_swap() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping ownership_transfer test: TEST_DATABASE_URL not set");
        return;
    };
    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner = seed_user_and_org(&pool, "ot_owner", "owner", None, true).await;
    let owner_id = "usr_ot_owner";
    let unverified_owner =
        seed_user_and_org(&pool, "ot_unv", "owner", Some(&owner.org_id), false).await;
    let unverified_owner_id = "usr_ot_unv";
    let admin = seed_user_and_org(&pool, "ot_admin", "admin", Some(&owner.org_id), true).await;
    let admin_id = "usr_ot_admin";
    let outsider = seed_user_and_org(&pool, "ot_out", "owner", None, true).await;
    let outsider_id = "usr_ot_out";

    // Pin instanceOwnerId to `owner`.
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"INSERT INTO "webServerSettings" ("id", "instanceOwnerId", "created_at", "updated_at")
           VALUES ('wss_ot', $1, $2, $2)"#,
    )
    .bind(owner_id)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    // 1. status for owner vs non-owner
    let (st, body) = trpc_query(server.addr, "ownershipTransfer.status", &owner.cookie, None).await;
    assert_eq!(st, 200, "status owner: {body}");
    assert_eq!(trpc_data(&body)["isInstanceOwner"], true);
    assert!(trpc_data(&body)["pending"].is_null());

    let (st, body) = trpc_query(server.addr, "ownershipTransfer.status", &admin.cookie, None).await;
    assert_eq!(st, 200, "status admin: {body}");
    assert_eq!(trpc_data(&body)["isInstanceOwner"], false);

    // 2. recipients: owner gets same-org admin, non-owner gets FORBIDDEN
    let (st, body) =
        trpc_query(server.addr, "ownershipTransfer.recipients", &owner.cookie, None).await;
    assert_eq!(st, 200, "recipients owner: {body}");
    let recips = trpc_data(&body).as_array().unwrap();
    assert!(recips.iter().any(|r| r["id"] == admin_id));
    assert!(!recips.iter().any(|r| r["id"] == outsider_id));

    let (st, _) =
        trpc_query(server.addr, "ownershipTransfer.recipients", &admin.cookie, None).await;
    assert_eq!(st, 403, "non-owner recipients forbidden");

    // 3. create rejects non-owner, cross-org recipient, wrong password, unverified sensitive action
    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &admin.cookie,
        json!({ "email": "ot_admin@example.com", "password": "TestPassword123!" }),
    )
    .await;
    assert_eq!(st, 403, "non-owner create forbidden");

    // Make unverified_owner not instance owner -> also 403; swap instanceOwnerId briefly to test sensitive verification
    sqlx::query(r#"UPDATE "webServerSettings" SET "instanceOwnerId" = $1 WHERE "id" = 'wss_ot'"#)
        .bind(unverified_owner_id)
        .execute(&pool)
        .await
        .unwrap();
    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &unverified_owner.cookie,
        json!({ "email": "ot_admin@example.com", "password": "TestPassword123!" }),
    )
    .await;
    assert_eq!(st, 403, "unverified create forbidden");
    sqlx::query(r#"UPDATE "webServerSettings" SET "instanceOwnerId" = $1 WHERE "id" = 'wss_ot'"#)
        .bind(owner_id)
        .execute(&pool)
        .await
        .unwrap();

    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &owner.cookie,
        json!({ "email": "ot_out@example.com", "password": "TestPassword123!" }),
    )
    .await;
    assert_eq!(st, 400, "cross-org recipient rejected");

    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &owner.cookie,
        json!({ "email": "ot_admin@example.com", "password": "WrongPassword!" }),
    )
    .await;
    assert_eq!(st, 400, "wrong password rejected");

    // 4. create succeeds
    let (st, body) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &owner.cookie,
        json!({ "email": "ot_admin@example.com", "password": "TestPassword123!" }),
    )
    .await;
    assert_eq!(st, 200, "create: {body}");
    assert_eq!(trpc_data(&body)["toUser"]["id"], admin_id);

    // 5. incoming visible to target, null to outsider
    let (st, body) =
        trpc_query(server.addr, "ownershipTransfer.incoming", &admin.cookie, None).await;
    assert_eq!(st, 200, "incoming admin: {body}");
    assert_eq!(trpc_data(&body)["fromUser"]["id"], owner_id);

    let (st, body) =
        trpc_query(server.addr, "ownershipTransfer.incoming", &outsider.cookie, None).await;
    assert_eq!(st, 200, "incoming outsider: {body}");
    assert!(trpc_data(&body).is_null());

    // 6. decline by non-target returns NOT_FOUND, decline by target clears it
    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.decline",
        &outsider.cookie,
        json!({}),
    )
    .await;
    assert_eq!(st, 404, "outsider decline must be NOT_FOUND");

    let (st, body) = trpc_mutate(
        server.addr,
        "ownershipTransfer.decline",
        &admin.cookie,
        json!({}),
    )
    .await;
    assert_eq!(st, 200, "decline: {body}");
    assert_eq!(trpc_data(&body), true);

    // 7. Re-create + cancel by owner
    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &owner.cookie,
        json!({ "email": "ot_admin@example.com", "password": "TestPassword123!" }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, body) = trpc_mutate(
        server.addr,
        "ownershipTransfer.cancel",
        &owner.cookie,
        json!({}),
    )
    .await;
    assert_eq!(st, 200, "cancel: {body}");
    assert_eq!(trpc_data(&body), true);

    // 8. Re-create + accept (atomic role swap verified in DB)
    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.create",
        &owner.cookie,
        json!({ "email": "ot_admin@example.com", "password": "TestPassword123!" }),
    )
    .await;
    assert_eq!(st, 200);

    // Non-target accept rejected
    let (st, _) = trpc_mutate(
        server.addr,
        "ownershipTransfer.accept",
        &outsider.cookie,
        json!({}),
    )
    .await;
    assert_eq!(st, 403, "outsider accept forbidden");

    let (st, body) = trpc_mutate(
        server.addr,
        "ownershipTransfer.accept",
        &admin.cookie,
        json!({}),
    )
    .await;
    assert_eq!(st, 200, "accept: {body}");
    assert_eq!(trpc_data(&body)["organizationsTransferred"], 1);

    let new_org_owner: String =
        sqlx::query_scalar(r#"SELECT "owner_id" FROM "organization" WHERE "id" = $1"#)
            .bind(&owner.org_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(new_org_owner, admin_id);

    let old_owner_role: String = sqlx::query_scalar(
        r#"SELECT "role" FROM "member" WHERE "organization_id" = $1 AND "user_id" = $2"#,
    )
    .bind(&owner.org_id)
    .bind(owner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_owner_role, "admin");

    let new_owner_role: String = sqlx::query_scalar(
        r#"SELECT "role" FROM "member" WHERE "organization_id" = $1 AND "user_id" = $2"#,
    )
    .bind(&owner.org_id)
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(new_owner_role, "owner");

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn project_export_import_roundtrip_rbac_and_validation() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping project_export_import test: TEST_DATABASE_URL not set");
        return;
    };
    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner_a = seed_user_and_org(&pool, "pei_oa", "owner", None, true).await;
    let owner_a_id = "usr_pei_oa";
    let member_a =
        seed_user_and_org(&pool, "pei_ma", "member", Some(&owner_a.org_id), true).await;
    let owner_b = seed_user_and_org(&pool, "pei_ob", "owner", None, true).await;

    let now_str = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "description", "createdAt", "organizationId", "assignedTo")
           VALUES ('proj_pei_a', 'Exported App', 'Roundtrip desc', $1, $2, $3)"#,
    )
    .bind(&now_str)
    .bind(&owner_a.org_id)
    .bind(owner_a_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "isDefault", "createdAt", "projectId", "assignedTo")
           VALUES ('env_pei_a', 'production', true, $1, 'proj_pei_a', $2)"#,
    )
    .bind(&now_str)
    .bind(owner_a_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "sourceType", "buildType", "dockerImage", "createdAt", "environmentId", "assignedTo")
           VALUES ('app_pei_a', 'Web', 'web-pei', 'docker'::"sourceType", 'nixpacks'::"buildType", 'nginx:alpine', $1, 'env_pei_a', $2)"#,
    )
    .bind(&now_str)
    .bind(owner_a_id)
    .execute(&pool)
    .await
    .unwrap();

    let passphrase = "StrongBundlePassphrase123!";

    // 1. Member FORBIDDEN on export
    let (st, _) = trpc_mutate(
        server.addr,
        "projectExportImport.export",
        &member_a.cookie,
        json!({ "projectId": "proj_pei_a", "passphrase": passphrase }),
    )
    .await;
    assert_eq!(st, 403, "member export forbidden");

    // 2. Cross-org NOT_FOUND on export
    let (st, _) = trpc_mutate(
        server.addr,
        "projectExportImport.export",
        &owner_b.cookie,
        json!({ "projectId": "proj_pei_a", "passphrase": passphrase }),
    )
    .await;
    assert_eq!(st, 404, "cross-org export must be NOT_FOUND");

    // 3. Export succeeds
    let (st, body) = trpc_mutate(
        server.addr,
        "projectExportImport.export",
        &owner_a.cookie,
        json!({ "projectId": "proj_pei_a", "passphrase": passphrase }),
    )
    .await;
    assert_eq!(st, 200, "export: {body}");
    let bundle = trpc_data(&body)["content"].as_str().unwrap().to_owned();
    assert!(trpc_data(&body)["filename"].as_str().unwrap().ends_with(".dokploy"));

    // 4. Rejects wrong passphrase / invalid bundle
    let (st, _) = trpc_mutate(
        server.addr,
        "projectExportImport.importPreview",
        &owner_b.cookie,
        json!({ "bundle": &bundle, "passphrase": "WrongPassphrase999!" }),
    )
    .await;
    assert_eq!(st, 400, "wrong passphrase rejected");

    let (st, _) = trpc_mutate(
        server.addr,
        "projectExportImport.import",
        &owner_b.cookie,
        json!({ "bundle": "not-json", "passphrase": passphrase }),
    )
    .await;
    assert_eq!(st, 400, "invalid bundle rejected");

    // 5. importPreview succeeds in target org B
    let (st, body) = trpc_mutate(
        server.addr,
        "projectExportImport.importPreview",
        &owner_b.cookie,
        json!({ "bundle": &bundle, "passphrase": passphrase }),
    )
    .await;
    assert_eq!(st, 200, "importPreview: {body}");
    assert_eq!(trpc_data(&body)["projectName"], "Exported App");
    assert_eq!(
        trpc_data(&body)["environments"][0]["services"][0]["name"],
        "Web"
    );

    // 6. import into org B creates fresh IDs
    let (st, body) = trpc_mutate(
        server.addr,
        "projectExportImport.import",
        &owner_b.cookie,
        json!({ "bundle": &bundle, "passphrase": passphrase }),
    )
    .await;
    assert_eq!(st, 200, "import: {body}");
    let imported_project_id = trpc_data(&body)["projectId"].as_str().unwrap().to_owned();
    assert_ne!(imported_project_id, "proj_pei_a");
    assert_eq!(trpc_data(&body)["environmentsCreated"], 1);
    assert_eq!(trpc_data(&body)["servicesCreated"], 1);

    let imported_org: String =
        sqlx::query_scalar(r#"SELECT "organizationId" FROM "project" WHERE "projectId" = $1"#)
            .bind(&imported_project_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(imported_org, owner_b.org_id);

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn transfer_start_rbac_scoping_and_not_implemented() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping transfer_start test: TEST_DATABASE_URL not set");
        return;
    };
    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner_a = seed_user_and_org(&pool, "tr_oa", "owner", None, true).await;
    let owner_a_id = "usr_tr_oa";
    let member_a =
        seed_user_and_org(&pool, "tr_ma", "member", Some(&owner_a.org_id), true).await;
    let owner_b = seed_user_and_org(&pool, "tr_ob", "owner", None, true).await;

    let now_str = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId", "assignedTo")
           VALUES ('proj_tr_a', 'Transfer Proj', $1, $2, $3)"#,
    )
    .bind(&now_str)
    .bind(&owner_a.org_id)
    .bind(owner_a_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "isDefault", "createdAt", "projectId", "assignedTo")
           VALUES ('env_tr_a', 'production', true, $1, 'proj_tr_a', $2)"#,
    )
    .bind(&now_str)
    .bind(owner_a_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "sourceType", "buildType", "createdAt", "environmentId", "assignedTo")
           VALUES ('app_tr_a', 'Svc', 'svc-tr', 'docker'::"sourceType", 'nixpacks'::"buildType", $1, 'env_tr_a', $2)"#,
    )
    .bind(&now_str)
    .bind(owner_a_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Member FORBIDDEN
    let (st, _) = trpc_mutate(
        server.addr,
        "transfer.start",
        &member_a.cookie,
        json!({ "serviceId": "app_tr_a", "serviceType": "application" }),
    )
    .await;
    assert_eq!(st, 403, "member transfer forbidden");

    // 2. Cross-org NOT_FOUND
    let (st, _) = trpc_mutate(
        server.addr,
        "transfer.start",
        &owner_b.cookie,
        json!({ "serviceId": "app_tr_a", "serviceType": "application" }),
    )
    .await;
    assert_eq!(st, 404, "cross-org transfer must be NOT_FOUND");

    // 3. Authorized owner gets honest NOT_IMPLEMENTED
    let (st, body) = trpc_mutate(
        server.addr,
        "transfer.start",
        &owner_a.cookie,
        json!({ "serviceId": "app_tr_a", "serviceType": "application" }),
    )
    .await;
    assert_eq!(st, 501, "transfer.start must return NOT_IMPLEMENTED: {body}");

    server.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
