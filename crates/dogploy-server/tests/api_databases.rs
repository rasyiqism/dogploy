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

const TEST_SECRET: &str = "api-databases-test-secret-do-not-use-in-prod-0123456789abcdef";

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
    let db_name = format!("dogploy_api_dbs_{}_{}", std::process::id(), nanos);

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
    let paths = BasePaths::new(std::env::temp_dir().join("dogploy-test-dbs"));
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
    TrpcResp { status, json }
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

async fn trpc_query(addr: std::net::SocketAddr, proc_name: &str, input: Value, cookie: &str) -> TrpcResp {
    let wrapped = json!({ "json": input }).to_string();
    let path = format!("/api/trpc/{proc_name}?input={}", urlencode(&wrapped));
    raw_http(addr, "GET", &path, Some(cookie), None).await
}

async fn trpc_mutation(addr: std::net::SocketAddr, proc_name: &str, input: Value, cookie: &str) -> TrpcResp {
    let wrapped = json!({ "json": input }).to_string();
    let path = format!("/api/trpc/{proc_name}");
    raw_http(addr, "POST", &path, Some(cookie), Some(&wrapped)).await
}

fn ok_data(resp: &TrpcResp) -> &Value {
    assert_eq!(resp.status, 200, "expected 200, got {}: {}", resp.status, resp.json);
    &resp.json["result"]["data"]["json"]
}

fn err_code(resp: &TrpcResp) -> &str {
    resp.json["error"]["json"]["data"]["code"]
        .as_str()
        .unwrap_or("")
}

async fn seed_user(services: &AppServices, user_id: &str, email: &str) {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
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
    .bind(&now_str)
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

#[allow(clippy::too_many_arguments)]
async fn seed_user_and_session(
    services: &AppServices,
    user_id: &str,
    email: &str,
    org_id: &str,
    role: &str,
    accessed_projects: &[&str],
    accessed_envs: &[&str],
    accessed_services: &[&str],
    verify_sensitive: bool,
) -> (String, String) {
    let now = Utc::now();
    seed_user(services, user_id, email).await;

    let member_id = format!("mem-{user_id}-{org_id}");
    sqlx::query(
        r#"
        INSERT INTO "member" (
            "id", "organization_id", "user_id", "role", "created_at",
            "canCreateProjects", "canAccessToSSHKeys", "canCreateServices",
            "canDeleteServices", "canDeleteProjects", "canAccessToDocker",
            "canAccessToAPI", "canAccessToGitProviders", "canAccessToTraefikFiles",
            "canDeleteEnvironments", "canCreateEnvironments",
            "accesedProjects", "accessedEnvironments", "accesedServices"
        )
        VALUES ($1, $2, $3, $4, $5, true, true, true, true, true, true, true, true, true, true, true, $6, $7, $8)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(&member_id)
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .bind(now.naive_utc())
    .bind(accessed_projects.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    .bind(accessed_envs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    .bind(accessed_services.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    .execute(&services.pool)
    .await
    .expect("insert member");

    let session_id = format!("sess-{user_id}-{org_id}");
    let token = format!("tok-{user_id}-{org_id}");
    let expires_at = now + Duration::hours(24);
    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
        VALUES ($1, $2, $3, $4, $4, $5, $6)
        "#,
    )
    .bind(&session_id)
    .bind(expires_at.naive_utc())
    .bind(&token)
    .bind(now.naive_utc())
    .bind(user_id)
    .bind(org_id)
    .execute(&services.pool)
    .await
    .expect("insert session");

    if verify_sensitive {
        sqlx::query(
            r#"UPDATE "session" SET "sensitive_verified_at" = $1 WHERE "id" = $2"#,
        )
        .bind(now.naive_utc())
        .bind(&session_id)
        .execute(&services.pool)
        .await
        .expect("verify session");
    } else {
        let old = (now - Duration::minutes(15)).naive_utc();
        sqlx::query(
            r#"UPDATE "session" SET "created_at" = $1, "sensitive_verified_at" = NULL WHERE "id" = $2"#,
        )
        .bind(old)
        .bind(&session_id)
        .execute(&services.pool)
        .await
        .expect("age session");
    }

    let signed = sign_session_token(&token, TEST_SECRET);
    (format!("{SESSION_COOKIE_NAME}={signed}"), session_id)
}

async fn seed_org_project_env(pool: &PgPool, org_id: &str, owner_id: &str, project_id: &str, env_id: &str, env2_id: &str) {
    let now = Utc::now().to_rfc3339();
    let now_naive = Utc::now().naive_utc();
    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "slug", "owner_id", "created_at", "require_sensitive_action_verification") VALUES ($1, $2, $3, $4, $5, true) ON CONFLICT ("id") DO NOTHING"#,
    )
    .bind(org_id)
    .bind(format!("Org {org_id}"))
    .bind(org_id)
    .bind(owner_id)
    .bind(now_naive)
    .execute(pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "organizationId", "createdAt") VALUES ($1, $2, $3, $4)"#,
    )
    .bind(project_id)
    .bind(format!("Project {project_id}"))
    .bind(org_id)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert project");

    for (eid, name) in [(env_id, "production"), (env2_id, "staging")] {
        sqlx::query(
            r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt") VALUES ($1, $2, $3, $4)"#,
        )
        .bind(eid)
        .bind(name)
        .bind(project_id)
        .bind(&now)
        .execute(pool)
        .await
        .expect("insert env");
    }
}

#[tokio::test]
async fn postgres_and_mysql_full_crud_rbac_and_security() {
    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping api_databases test (TEST_DATABASE_URL not set)");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let srv = spawn_server(pool.clone()).await;

    seed_user(&srv.services, "user-a-owner", "owner-a@example.com").await;
    seed_user(&srv.services, "user-b-owner", "owner-b@example.com").await;
    seed_org_project_env(&pool, "org-a", "user-a-owner", "proj-a", "env-a1", "env-a2").await;
    seed_org_project_env(&pool, "org-b", "user-b-owner", "proj-b", "env-b1", "env-b2").await;

    let (owner_a_cookie, _owner_a_sid) = seed_user_and_session(
        &srv.services,
        "user-a-owner",
        "owner-a@example.com",
        "org-a",
        "owner",
        &[],
        &[],
        &[],
        true,
    )
    .await;

    let (owner_a_unverified_cookie, _) = seed_user_and_session(
        &srv.services,
        "user-a-unv",
        "unv-a@example.com",
        "org-a",
        "owner",
        &[],
        &[],
        &[],
        false,
    )
    .await;

    let (owner_b_cookie, _) = seed_user_and_session(
        &srv.services,
        "user-b-owner",
        "owner-b@example.com",
        "org-b",
        "owner",
        &[],
        &[],
        &[],
        true,
    )
    .await;

    // -----------------------------------------------------------------------
    // 1. Postgres full CRUD + default mount
    // -----------------------------------------------------------------------
    let pg_create = trpc_mutation(
        srv.addr,
        "postgres.create",
        json!({
            "name": "Primary PG",
            "databaseName": "app_db",
            "databaseUser": "app_user",
            "databasePassword": "SafePassword123",
            "dockerImage": "postgres:18",
            "description": "100% ready_prod",
            "environmentId": "env-a1"
        }),
        &owner_a_cookie,
    )
    .await;
    let pg_data = ok_data(&pg_create);
    let pg_id = pg_data["postgresId"].as_str().expect("postgresId").to_owned();
    assert_eq!(pg_data["databaseName"], "app_db");
    assert_eq!(pg_data["applicationStatus"], "idle");

    let pg_one = trpc_query(srv.addr, "postgres.one", json!({ "postgresId": pg_id }), &owner_a_cookie).await;
    let pg_one_data = ok_data(&pg_one);
    assert_eq!(pg_one_data["environment"]["project"]["organizationId"], "org-a");
    let mounts = pg_one_data["mounts"].as_array().expect("mounts array");
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0]["mountPath"], "/var/lib/postgresql/18/docker");

    let pg_upd = trpc_mutation(
        srv.addr,
        "postgres.update",
        json!({
            "postgresId": pg_id,
            "name": "Primary PG Updated",
            "replicas": 2
        }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&pg_upd), &json!(true));

    let pg_env = trpc_mutation(
        srv.addr,
        "postgres.saveEnvironment",
        json!({ "postgresId": pg_id, "env": "FOO=bar\n" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&pg_env), &json!(true));

    let pg_status = trpc_mutation(
        srv.addr,
        "postgres.changeStatus",
        json!({ "postgresId": pg_id, "applicationStatus": "done" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&pg_status)["applicationStatus"], "done");

    // -----------------------------------------------------------------------
    // 2. MySQL full CRUD + default mount
    // -----------------------------------------------------------------------
    let my_create = trpc_mutation(
        srv.addr,
        "mysql.create",
        json!({
            "name": "Primary MySQL",
            "databaseName": "shop_db",
            "databaseUser": "shop_user",
            "databasePassword": "SafePassword123",
            "rootPassword": "RootPassword456",
            "description": "50_percent_mysql",
            "environmentId": "env-a1"
        }),
        &owner_a_cookie,
    )
    .await;
    let my_data = ok_data(&my_create);
    let my_id = my_data["mysqlId"].as_str().expect("mysqlId").to_owned();
    assert_eq!(my_data["databaseName"], "shop_db");

    let my_one = trpc_query(srv.addr, "mysql.one", json!({ "mysqlId": my_id }), &owner_a_cookie).await;
    let my_one_data = ok_data(&my_one);
    assert_eq!(my_one_data["mounts"][0]["mountPath"], "/var/lib/mysql");

    let my_upd = trpc_mutation(
        srv.addr,
        "mysql.update",
        json!({ "mysqlId": my_id, "name": "Primary MySQL Updated" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&my_upd), &json!(true));

    let my_env = trpc_mutation(
        srv.addr,
        "mysql.saveEnvironment",
        json!({ "mysqlId": my_id, "env": "MYSQL_EXTRA=1" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&my_env), &json!(true));

    let my_status = trpc_mutation(
        srv.addr,
        "mysql.changeStatus",
        json!({ "mysqlId": my_id, "applicationStatus": "running" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&my_status)["applicationStatus"], "running");

    // -----------------------------------------------------------------------
    // 3. Cross-org isolation: NOT_FOUND on one, update, remove, move
    // -----------------------------------------------------------------------
    for (proc_name, payload) in [
        ("postgres.one", json!({ "postgresId": pg_id })),
        ("postgres.update", json!({ "postgresId": pg_id, "name": "hacked" })),
        ("postgres.remove", json!({ "postgresId": pg_id })),
        ("postgres.move", json!({ "postgresId": pg_id, "targetEnvironmentId": "env-b1" })),
        ("mysql.one", json!({ "mysqlId": my_id })),
        ("mysql.update", json!({ "mysqlId": my_id, "name": "hacked" })),
        ("mysql.remove", json!({ "mysqlId": my_id })),
        ("mysql.move", json!({ "mysqlId": my_id, "targetEnvironmentId": "env-b1" })),
    ] {
        let resp = if proc_name.ends_with(".one") {
            trpc_query(srv.addr, proc_name, payload, &owner_b_cookie).await
        } else {
            trpc_mutation(srv.addr, proc_name, payload, &owner_b_cookie).await
        };
        assert_eq!(err_code(&resp), "NOT_FOUND", "{proc_name} cross-org should be NOT_FOUND, got {}", resp.json);
    }

    // Owner A attempting to move into Org B's environment must fail with NOT_FOUND
    let pg_cross_move = trpc_mutation(
        srv.addr,
        "postgres.move",
        json!({ "postgresId": pg_id, "targetEnvironmentId": "env-b1" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(err_code(&pg_cross_move), "NOT_FOUND");

    let my_cross_move = trpc_mutation(
        srv.addr,
        "mysql.move",
        json!({ "mysqlId": my_id, "targetEnvironmentId": "env-b1" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(err_code(&my_cross_move), "NOT_FOUND");

    // Same-org move succeeds
    let pg_move = trpc_mutation(
        srv.addr,
        "postgres.move",
        json!({ "postgresId": pg_id, "targetEnvironmentId": "env-a2" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&pg_move)["environmentId"], "env-a2");

    let my_move = trpc_mutation(
        srv.addr,
        "mysql.move",
        json!({ "mysqlId": my_id, "targetEnvironmentId": "env-a2" }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&my_move)["environmentId"], "env-a2");

    // -----------------------------------------------------------------------
    // 4. Member RBAC: accessedServices enforced
    // -----------------------------------------------------------------------
    let (member_no_svc_cookie, _) = seed_user_and_session(
        &srv.services,
        "user-a-mem-none",
        "mem-none@example.com",
        "org-a",
        "member",
        &["proj-a"],
        &["env-a1", "env-a2"],
        &[],
        true,
    )
    .await;

    let (member_pg_only_cookie, _) = seed_user_and_session(
        &srv.services,
        "user-a-mem-pg",
        "mem-pg@example.com",
        "org-a",
        "member",
        &["proj-a"],
        &["env-a1", "env-a2"],
        &[pg_id.as_str()],
        true,
    )
    .await;

    assert_eq!(
        err_code(&trpc_query(srv.addr, "postgres.one", json!({ "postgresId": pg_id }), &member_no_svc_cookie).await),
        "FORBIDDEN"
    );
    assert_eq!(
        err_code(&trpc_query(srv.addr, "mysql.one", json!({ "mysqlId": my_id }), &member_no_svc_cookie).await),
        "FORBIDDEN"
    );
    assert_eq!(
        ok_data(&trpc_query(srv.addr, "postgres.one", json!({ "postgresId": pg_id }), &member_pg_only_cookie).await)["postgresId"],
        pg_id
    );
    assert_eq!(
        err_code(&trpc_query(srv.addr, "mysql.one", json!({ "mysqlId": my_id }), &member_pg_only_cookie).await),
        "FORBIDDEN"
    );

    // Non-admin member cannot add traefik.* labels via update
    let traefik_resp = trpc_mutation(
        srv.addr,
        "postgres.update",
        json!({
            "postgresId": pg_id,
            "labelsSwarm": { "traefik.enable": "true" }
        }),
        &member_pg_only_cookie,
    )
    .await;
    assert_eq!(err_code(&traefik_resp), "FORBIDDEN");

    // -----------------------------------------------------------------------
    // 5. changePassword rejects invalid / SQL injection chars
    // -----------------------------------------------------------------------
    for bad_pw in ["bad'pass", r"bad\pass", "bad\npass", "bad$pass", "bad pass", "bad\"pass", ""] {
        let r_pg = trpc_mutation(
            srv.addr,
            "postgres.changePassword",
            json!({ "postgresId": pg_id, "password": bad_pw }),
            &owner_a_cookie,
        )
        .await;
        assert_eq!(err_code(&r_pg), "BAD_REQUEST", "postgres.changePassword should reject {bad_pw:?}");

        let r_my = trpc_mutation(
            srv.addr,
            "mysql.changePassword",
            json!({ "mysqlId": my_id, "password": bad_pw }),
            &owner_a_cookie,
        )
        .await;
        assert_eq!(err_code(&r_my), "BAD_REQUEST", "mysql.changePassword should reject {bad_pw:?}");
    }

    // -----------------------------------------------------------------------
    // 6. Search pagination + ILIKE escaping (%, _)
    // -----------------------------------------------------------------------
    let pg_search_pct = trpc_query(
        srv.addr,
        "postgres.search",
        json!({ "q": "100%", "limit": 10, "offset": 0 }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&pg_search_pct)["total"], 1);

    let pg_search_wild = trpc_query(
        srv.addr,
        "postgres.search",
        json!({ "q": "%%%", "limit": 10, "offset": 0 }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&pg_search_wild)["total"], 0);

    let my_search_under = trpc_query(
        srv.addr,
        "mysql.search",
        json!({ "q": "50_percent", "limit": 1, "offset": 0 }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&my_search_under)["total"], 1);

    let my_search_offset = trpc_query(
        srv.addr,
        "mysql.search",
        json!({ "q": "50_percent", "limit": 1, "offset": 1 }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&my_search_offset)["items"].as_array().unwrap().len(), 0);

    // -----------------------------------------------------------------------
    // 7. remove rejects unverified sensitive session, succeeds when verified
    // -----------------------------------------------------------------------
    let unv_pg_rm = trpc_mutation(
        srv.addr,
        "postgres.remove",
        json!({ "postgresId": pg_id }),
        &owner_a_unverified_cookie,
    )
    .await;
    assert_eq!(err_code(&unv_pg_rm), "FORBIDDEN");

    let unv_my_rm = trpc_mutation(
        srv.addr,
        "mysql.remove",
        json!({ "mysqlId": my_id }),
        &owner_a_unverified_cookie,
    )
    .await;
    assert_eq!(err_code(&unv_my_rm), "FORBIDDEN");

    let rm_pg = trpc_mutation(
        srv.addr,
        "postgres.remove",
        json!({ "postgresId": pg_id }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&rm_pg)["postgresId"], pg_id);

    let rm_my = trpc_mutation(
        srv.addr,
        "mysql.remove",
        json!({ "mysqlId": my_id }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&rm_my)["mysqlId"], my_id);

    let pg_exists: Option<String> = sqlx::query_scalar(
        r#"SELECT "postgresId" FROM "postgres" WHERE "postgresId" = $1"#,
    )
    .bind(&pg_id)
    .fetch_optional(&pool)
    .await
    .expect("check pg deleted");
    assert!(pg_exists.is_none());

    // -----------------------------------------------------------------------
    // 8. MariaDB CRUD, rootPassword, cross-org NOT_FOUND, RBAC, injection, remove
    // -----------------------------------------------------------------------
    let maria_create = trpc_mutation(
        srv.addr,
        "mariadb.create",
        json!({
            "name": "Maria Primary",
            "databaseName": "maria_db",
            "databaseUser": "maria_user",
            "databasePassword": "ValidMariaPassword1!",
            "rootPassword": "RootMariaPassword1!",
            "description": "100% mariadb primary",
            "environmentId": "env-a1"
        }),
        &owner_a_cookie,
    )
    .await;
    // Note: `!` is disallowed by DATABASE_PASSWORD_REGEX
    assert_eq!(err_code(&maria_create), "BAD_REQUEST");

    let maria_create = trpc_mutation(
        srv.addr,
        "mariadb.create",
        json!({
            "name": "Maria Primary",
            "databaseName": "maria_db",
            "databaseUser": "maria_user",
            "databasePassword": "ValidMariaPassword1@",
            "rootPassword": "RootMariaPassword1@",
            "description": "100% mariadb primary",
            "environmentId": "env-a1"
        }),
        &owner_a_cookie,
    )
    .await;
    let maria_data = ok_data(&maria_create);
    let maria_id = maria_data["mariadbId"].as_str().unwrap().to_owned();
    assert_eq!(maria_data["rootPassword"], "RootMariaPassword1@");
    assert_eq!(maria_data["dockerImage"], "mariadb:11");

    // Verify mariadb.one returns relations + mount
    let maria_one = trpc_query(
        srv.addr,
        "mariadb.one",
        json!({ "mariadbId": maria_id }),
        &owner_a_cookie,
    )
    .await;
    let maria_one_data = ok_data(&maria_one);
    assert_eq!(maria_one_data["mounts"].as_array().unwrap().len(), 1);
    assert_eq!(
        maria_one_data["mounts"][0]["mountPath"],
        "/var/lib/mysql"
    );

    // Update rootPassword via databaseRootPassword alias
    let maria_upd = trpc_mutation(
        srv.addr,
        "mariadb.update",
        json!({
            "mariadbId": maria_id,
            "databaseRootPassword": "NewRootMariaPassword2#"
        }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&maria_upd), &json!(true));
    let maria_after_upd = trpc_query(
        srv.addr,
        "mariadb.one",
        json!({ "mariadbId": maria_id }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(
        ok_data(&maria_after_upd)["rootPassword"],
        "NewRootMariaPassword2#"
    );

    // saveEnvironment & changeStatus
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mariadb.saveEnvironment",
                json!({ "mariadbId": maria_id, "env": "MARIADB_AUTO_UPGRADE=1" }),
                &owner_a_cookie
            )
            .await
        ),
        &json!(true)
    );
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mariadb.changeStatus",
                json!({ "mariadbId": maria_id, "applicationStatus": "running" }),
                &owner_a_cookie
            )
            .await
        )["applicationStatus"],
        "running"
    );

    // -----------------------------------------------------------------------
    // 9. Mongo CRUD + replicaSets
    // -----------------------------------------------------------------------
    let mongo_create = trpc_mutation(
        srv.addr,
        "mongo.create",
        json!({
            "name": "Mongo RS",
            "databaseUser": "mongo_admin",
            "databasePassword": "ValidMongoPassword1@",
            "replicaSets": true,
            "description": "50_percent mongo replica",
            "environmentId": "env-a1"
        }),
        &owner_a_cookie,
    )
    .await;
    let mongo_data = ok_data(&mongo_create);
    let mongo_id = mongo_data["mongoId"].as_str().unwrap().to_owned();
    assert_eq!(mongo_data["replicaSets"], json!(true));
    assert_eq!(mongo_data["dockerImage"], "mongo:8");

    // Verify mongo.one has /data/db mount
    let mongo_one = trpc_query(
        srv.addr,
        "mongo.one",
        json!({ "mongoId": mongo_id }),
        &owner_a_cookie,
    )
    .await;
    let mongo_one_data = ok_data(&mongo_one);
    assert_eq!(mongo_one_data["replicaSets"], json!(true));
    assert_eq!(mongo_one_data["mounts"][0]["mountPath"], "/data/db");

    // Toggle replicaSets via mongo.update
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mongo.update",
                json!({ "mongoId": mongo_id, "replicaSets": false }),
                &owner_a_cookie
            )
            .await
        ),
        &json!(true)
    );
    let mongo_after_upd = trpc_query(
        srv.addr,
        "mongo.one",
        json!({ "mongoId": mongo_id }),
        &owner_a_cookie,
    )
    .await;
    assert_eq!(ok_data(&mongo_after_upd)["replicaSets"], json!(false));

    // saveEnvironment & changeStatus
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mongo.saveEnvironment",
                json!({ "mongoId": mongo_id, "env": "MONGO_LOG_LEVEL=1" }),
                &owner_a_cookie
            )
            .await
        ),
        &json!(true)
    );
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mongo.changeStatus",
                json!({ "mongoId": mongo_id, "applicationStatus": "done" }),
                &owner_a_cookie
            )
            .await
        )["applicationStatus"],
        "done"
    );

    // -----------------------------------------------------------------------
    // 10. Cross-org NOT_FOUND (including move) for MariaDB and Mongo
    // -----------------------------------------------------------------------
    assert_eq!(
        err_code(&trpc_query(srv.addr, "mariadb.one", json!({ "mariadbId": maria_id }), &owner_b_cookie).await),
        "NOT_FOUND"
    );
    assert_eq!(
        err_code(&trpc_query(srv.addr, "mongo.one", json!({ "mongoId": mongo_id }), &owner_b_cookie).await),
        "NOT_FOUND"
    );
    assert_eq!(
        err_code(
            &trpc_mutation(
                srv.addr,
                "mariadb.move",
                json!({ "mariadbId": maria_id, "targetEnvironmentId": "env-b1" }),
                &owner_a_cookie
            )
            .await
        ),
        "NOT_FOUND"
    );
    assert_eq!(
        err_code(
            &trpc_mutation(
                srv.addr,
                "mongo.move",
                json!({ "mongoId": mongo_id, "targetEnvironmentId": "env-b1" }),
                &owner_a_cookie
            )
            .await
        ),
        "NOT_FOUND"
    );

    // Same-org move succeeds
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mariadb.move",
                json!({ "mariadbId": maria_id, "targetEnvironmentId": "env-a2" }),
                &owner_a_cookie
            )
            .await
        )["environmentId"],
        "env-a2"
    );
    assert_eq!(
        ok_data(
            &trpc_mutation(
                srv.addr,
                "mongo.move",
                json!({ "mongoId": mongo_id, "targetEnvironmentId": "env-a2" }),
                &owner_a_cookie
            )
            .await
        )["environmentId"],
        "env-a2"
    );

    // -----------------------------------------------------------------------
    // 11. Member RBAC accessedServices + traefik label block
    // -----------------------------------------------------------------------
    let (member_maria_only_cookie, _) = seed_user_and_session(
        &srv.services,
        "user-a-mem-maria",
        "mem-maria@example.com",
        "org-a",
        "member",
        &["proj-a"],
        &["env-a1", "env-a2"],
        &[maria_id.as_str()],
        true,
    )
    .await;

    assert_eq!(
        err_code(&trpc_query(srv.addr, "mariadb.one", json!({ "mariadbId": maria_id }), &member_no_svc_cookie).await),
        "FORBIDDEN"
    );
    assert_eq!(
        err_code(&trpc_query(srv.addr, "mongo.one", json!({ "mongoId": mongo_id }), &member_no_svc_cookie).await),
        "FORBIDDEN"
    );
    assert_eq!(
        ok_data(&trpc_query(srv.addr, "mariadb.one", json!({ "mariadbId": maria_id }), &member_maria_only_cookie).await)["mariadbId"],
        maria_id
    );
    assert_eq!(
        err_code(&trpc_query(srv.addr, "mongo.one", json!({ "mongoId": mongo_id }), &member_maria_only_cookie).await),
        "FORBIDDEN"
    );
    assert_eq!(
        err_code(
            &trpc_mutation(
                srv.addr,
                "mariadb.update",
                json!({ "mariadbId": maria_id, "labelsSwarm": { "traefik.enable": "true" } }),
                &member_maria_only_cookie
            )
            .await
        ),
        "FORBIDDEN"
    );

    // -----------------------------------------------------------------------
    // 12. changePassword injection rejection for MariaDB and Mongo
    // -----------------------------------------------------------------------
    for bad_pw in ["bad'pass", r"bad\pass", "bad\npass", "bad$pass", "bad pass", "bad\"pass", ""] {
        let r_maria = trpc_mutation(
            srv.addr,
            "mariadb.changePassword",
            json!({ "mariadbId": maria_id, "password": bad_pw, "type": "root" }),
            &owner_a_cookie,
        )
        .await;
        assert_eq!(err_code(&r_maria), "BAD_REQUEST", "mariadb.changePassword should reject {bad_pw:?}");

        let r_mongo = trpc_mutation(
            srv.addr,
            "mongo.changePassword",
            json!({ "mongoId": mongo_id, "password": bad_pw }),
            &owner_a_cookie,
        )
        .await;
        assert_eq!(err_code(&r_mongo), "BAD_REQUEST", "mongo.changePassword should reject {bad_pw:?}");
    }

    // -----------------------------------------------------------------------
    // 13. Search escaping + remove sensitive verification
    // -----------------------------------------------------------------------
    assert_eq!(
        ok_data(&trpc_query(srv.addr, "mariadb.search", json!({ "q": "100%" }), &owner_a_cookie).await)["total"],
        1
    );
    assert_eq!(
        ok_data(&trpc_query(srv.addr, "mongo.search", json!({ "q": "50_percent" }), &owner_a_cookie).await)["total"],
        1
    );

    assert_eq!(
        err_code(&trpc_mutation(srv.addr, "mariadb.remove", json!({ "mariadbId": maria_id }), &owner_a_unverified_cookie).await),
        "FORBIDDEN"
    );
    assert_eq!(
        err_code(&trpc_mutation(srv.addr, "mongo.remove", json!({ "mongoId": mongo_id }), &owner_a_unverified_cookie).await),
        "FORBIDDEN"
    );

    assert_eq!(
        ok_data(&trpc_mutation(srv.addr, "mariadb.remove", json!({ "mariadbId": maria_id }), &owner_a_cookie).await)["mariadbId"],
        maria_id
    );
    assert_eq!(
        ok_data(&trpc_mutation(srv.addr, "mongo.remove", json!({ "mongoId": mongo_id }), &owner_a_cookie).await)["mongoId"],
        mongo_id
    );

    let maria_exists: Option<String> = sqlx::query_scalar(
        r#"SELECT "mariadbId" FROM "mariadb" WHERE "mariadbId" = $1"#,
    )
    .bind(&maria_id)
    .fetch_optional(&pool)
    .await
    .expect("check maria deleted");
    assert!(maria_exists.is_none());

    let mongo_exists: Option<String> = sqlx::query_scalar(
        r#"SELECT "mongoId" FROM "mongo" WHERE "mongoId" = $1"#,
    )
    .bind(&mongo_id)
    .fetch_optional(&pool)
    .await
    .expect("check mongo deleted");
    assert!(mongo_exists.is_none());

    srv.handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
