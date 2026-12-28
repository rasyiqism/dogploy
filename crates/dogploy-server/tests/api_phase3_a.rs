use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{Duration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::{DeploymentQueue, QueueJobSnapshot};
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::api::{build_trpc_router, AppServices};
use dogploy_server::{build_app, AppState};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "api-phase3-a-test-secret-do-not-use-0123456789abcdef0123456789";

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
    let db_name = format!("dogploy_api_p3a_{}_{}", std::process::id(), nanos);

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
    captured_jobs: Arc<Mutex<Vec<QueueJobSnapshot>>>,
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
    let paths = BasePaths::new(std::env::temp_dir().join("dogploy-test-phase3a"));
    let captured_jobs: Arc<Mutex<Vec<QueueJobSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    let jobs_clone = Arc::clone(&captured_jobs);
    let queue = DeploymentQueue::new(
        Arc::new(|_| 2),
        Arc::new(move |job| {
            let jobs_clone = Arc::clone(&jobs_clone);
            Box::pin(async move {
                jobs_clone.lock().unwrap().push(job);
                Ok(())
            })
        }),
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
        captured_jobs,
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
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write headers");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let raw = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = raw.split_once("\r\n\r\n").expect("http separator");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status");
    (status, body_part.to_owned())
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn trpc_query(addr: std::net::SocketAddr, proc_name: &str, input: Value, cookie: &str) -> TrpcResp {
    let wrapped = json!({ "json": input });
    let path = format!("/api/trpc/{proc_name}?input={}", urlencode(&wrapped.to_string()));
    let (status, raw_body) = raw_http(addr, "GET", &path, Some(cookie), None).await;
    let json = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    TrpcResp {
        status,
        raw_body,
        json,
    }
}

async fn trpc_mutate(addr: std::net::SocketAddr, proc_name: &str, input: Value, cookie: &str) -> TrpcResp {
    let wrapped = json!({ "json": input }).to_string();
    let path = format!("/api/trpc/{proc_name}");
    let (status, raw_body) = raw_http(addr, "POST", &path, Some(cookie), Some(&wrapped)).await;
    let json = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    TrpcResp {
        status,
        raw_body,
        json,
    }
}

fn unwrap_result(resp: &TrpcResp) -> &Value {
    assert_eq!(resp.status, 200, "expected 200, got {} body={}", resp.status, resp.raw_body);
    resp.json
        .pointer("/result/data/json")
        .unwrap_or_else(|| panic!("missing result.data.json in {}", resp.raw_body))
}

fn error_code(resp: &TrpcResp) -> &str {
    resp.json
        .pointer("/error/json/data/code")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing error code in {}", resp.raw_body))
}

#[allow(clippy::too_many_arguments)]
async fn seed_org_and_user(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    email: &str,
    role: &str,
    accessed_projects: &[&str],
    accessed_environments: &[&str],
    accessed_services: &[&str],
    can_create_services: bool,
) -> String {
    let now = Utc::now().naive_utc();
    let pw_hash = hash_password("TestPass123!").expect("hash");

    let now_rfc3339 = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "user" ("id", "firstName", "lastName", "email", "email_verified", "role", "createdAt", "created_at", "updated_at")
           VALUES ($1, 'Test', 'User', $2, true, $3, $4, $5, $5)"#,
    )
    .bind(user_id)
    .bind(email)
    .bind(if role == "owner" || role == "admin" { "admin" } else { "user" })
    .bind(&now_rfc3339)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "created_at", "owner_id")
           VALUES ($1, $2, $3, $4)
           ON CONFLICT ("id") DO NOTHING"#,
    )
    .bind(org_id)
    .bind(format!("Org {org_id}"))
    .bind(now)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
           VALUES ($1, $2, 'credential', $2, $3, $4, $4)"#,
    )
    .bind(format!("acc-{user_id}"))
    .bind(user_id)
    .bind(&pw_hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert account");

    let proj_vec: Vec<String> = accessed_projects.iter().map(|s| (*s).to_owned()).collect();
    let env_vec: Vec<String> = accessed_environments.iter().map(|s| (*s).to_owned()).collect();
    let svc_vec: Vec<String> = accessed_services.iter().map(|s| (*s).to_owned()).collect();

    sqlx::query(
        r#"INSERT INTO "member" (
               "id", "organization_id", "user_id", "role", "created_at",
               "is_default", "accesedProjects", "accessedEnvironments", "accesedServices",
               "canCreateServices", "canDeleteServices"
           )
           VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8, $9, false)"#,
    )
    .bind(format!("mem-{user_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .bind(now)
    .bind(proj_vec)
    .bind(env_vec)
    .bind(svc_vec)
    .bind(can_create_services)
    .execute(pool)
    .await
    .expect("insert member");

    let raw_token = format!("tok-{user_id}");
    let expires = Utc::now().naive_utc() + Duration::days(1);
    sqlx::query(
        r#"INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
           VALUES ($1, $2, $3, $4, $4, $5, $6)"#,
    )
    .bind(format!("ses-{user_id}"))
    .bind(expires)
    .bind(&raw_token)
    .bind(now)
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(&raw_token, TEST_SECRET);
    format!("{SESSION_COOKIE_NAME}={signed}")
}

#[allow(clippy::too_many_arguments)]
async fn seed_project_env_app(
    pool: &PgPool,
    org_id: &str,
    project_id: &str,
    env_id: &str,
    app_id: &str,
    app_name: &str,
    source_type: &str,
    preview_wildcard: Option<&str>,
    preview_limit: i32,
) {
    let now_str = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "organizationId", "createdAt")
           VALUES ($1, $2, $3, $4)
           ON CONFLICT ("projectId") DO NOTHING"#,
    )
    .bind(project_id)
    .bind(format!("Project {project_id}"))
    .bind(org_id)
    .bind(&now_str)
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt")
           VALUES ($1, $2, $3, $4)
           ON CONFLICT ("environmentId") DO NOTHING"#,
    )
    .bind(env_id)
    .bind(format!("Env {env_id}"))
    .bind(project_id)
    .bind(&now_str)
    .execute(pool)
    .await
    .expect("insert env");

    sqlx::query(
        r#"INSERT INTO "application" (
               "applicationId", "name", "appName", "environmentId",
               "sourceType", "previewWildcard", "previewLimit",
               "previewPath", "previewPort", "previewHttps", "createdAt"
           )
           VALUES ($1, $2, $3, $4, $5::"sourceType", $6, $7, '/', 3000, true, $8)"#,
    )
    .bind(app_id)
    .bind(format!("App {app_id}"))
    .bind(app_name)
    .bind(env_id)
    .bind(source_type)
    .bind(preview_wildcard)
    .bind(preview_limit)
    .bind(&now_str)
    .execute(pool)
    .await
    .expect("insert app");
}

#[tokio::test]
async fn preview_deployment_crud_cross_org_rbac_and_validation() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => {
            eprintln!("skipping preview_deployment_crud_cross_org_rbac_and_validation: TEST_DATABASE_URL unset");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    // Seed Org A owner + Org B owner + apps
    let owner_a = seed_org_and_user(&pool, "org-a", "user-a", "a@example.com", "owner", &[], &[], &[], true).await;
    let owner_b = seed_org_and_user(&pool, "org-b", "user-b", "b@example.com", "owner", &[], &[], &[], true).await;

    seed_project_env_app(&pool, "org-a", "proj-a", "env-a", "app-git", "my-git-app", "github", Some("*.preview.example.com"), 2).await;
    seed_project_env_app(&pool, "org-a", "proj-a", "env-a", "app-docker", "my-docker-app", "docker", Some("*.preview.example.com"), 3).await;
    seed_project_env_app(&pool, "org-a", "proj-a", "env-a", "app-drop", "my-drop-app", "drop", Some("*.preview.example.com"), 3).await;
    seed_project_env_app(&pool, "org-a", "proj-a", "env-a", "app-bad-wc", "my-bad-wc", "github", Some("not-a-wildcard.example.com"), 3).await;
    seed_project_env_app(&pool, "org-b", "proj-b", "env-b", "app-b", "org-b-app", "github", Some("*.b.example.com"), 3).await;

    // Seed Members in Org A
    let member_no_access = seed_org_and_user(&pool, "org-a", "mem-none", "mn@example.com", "member", &[], &[], &[], false).await;
    let member_read_deploy = seed_org_and_user(&pool, "org-a", "mem-rd", "mrd@example.com", "member", &["proj-a"], &["env-a"], &["app-git"], false).await;
    let member_full = seed_org_and_user(&pool, "org-a", "mem-full", "mf@example.com", "member", &["proj-a"], &["env-a"], &["app-git"], true).await;

    // --- 1. Input Validation ---
    for bad_branch in ["../evil", "-flag", "feat;id", "feat$(whoami)", "feat`ls`", "a//b", "bad\nline"] {
        let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
            "applicationId": "app-git",
            "branch": bad_branch,
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "branch {bad_branch:?} should fail");
    }

    for bad_tag in ["-1.0", "latest;rm", "v1$(id)", "has space"] {
        let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
            "applicationId": "app-docker",
            "tag": bad_tag,
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "tag {bad_tag:?} should fail");
    }

    for bad_pr_num in ["12a", "-1", "42;ls"] {
        let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
            "applicationId": "app-git",
            "branch": "feat/pr",
            "pullRequestNumber": bad_pr_num,
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "pullRequestNumber {bad_pr_num:?} should fail");
    }

    for bad_title in ["Fix $(id)", "Fix;drop", "Line\nBreak", "Back`tick`"] {
        let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
            "applicationId": "app-git",
            "branch": "feat/pr",
            "pullRequestTitle": bad_title,
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "pullRequestTitle {bad_title:?} should fail");
    }

    for bad_url in ["javascript:alert(1)", "ftp://example.com/pr/1", "file:///etc/passwd", "https://", "https://example.com/a\nb"] {
        let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
            "applicationId": "app-git",
            "branch": "feat/pr",
            "pullRequestURL": bad_url,
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "pullRequestURL {bad_url:?} should fail");
    }

    // Source type checks
    let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-git",
        "tag": "v1.0.0",
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-docker",
        "branch": "main",
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-drop",
        "branch": "main",
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    // Wildcard domain check
    let r = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-bad-wc",
        "branch": "feat/wc",
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    // --- 2. Full CRUD Lifecycle ---
    let create_resp = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-git",
        "branch": "feat/login",
    }), &owner_a).await;
    let created = unwrap_result(&create_resp);
    let preview_id = created["previewDeploymentId"].as_str().expect("previewDeploymentId").to_owned();
    let preview_url = created["url"].as_str().expect("url");
    assert!(preview_url.starts_with("https://preview-my-git-app-"), "unexpected url: {preview_url}");
    assert!(preview_url.ends_with(".preview.example.com"), "unexpected url: {preview_url}");

    // Upsert same branch returns same previewDeploymentId
    let upsert_resp = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-git",
        "branch": "feat/login",
    }), &owner_a).await;
    assert_eq!(unwrap_result(&upsert_resp)["previewDeploymentId"].as_str(), Some(preview_id.as_str()));

    // Verify forwardAuthEnabled forced false on preview domain
    let fa_enabled: bool = sqlx::query_scalar(
        r#"SELECT "forwardAuthEnabled" FROM "domain" WHERE "previewDeploymentId" = $1 LIMIT 1"#,
    )
    .bind(&preview_id)
    .fetch_one(&pool)
    .await
    .expect("query domain");
    assert!(!fa_enabled, "forwardAuthEnabled must always be false");

    // Create 2nd preview (with PR metadata) -> succeeds (limit = 2)
    let create2 = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-git",
        "branch": "feat/pr-42",
        "pullRequestId": "pr-42",
        "pullRequestNumber": "42",
        "pullRequestTitle": "Add login page",
        "pullRequestURL": "https://github.com/org/repo/pull/42",
    }), &owner_a).await;
    let preview2_id = unwrap_result(&create2)["previewDeploymentId"].as_str().expect("id2").to_owned();

    // 3rd preview hits previewLimit = 2 -> PRECONDITION_FAILED
    let limit_resp = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-git",
        "branch": "feat/over-limit",
    }), &owner_a).await;
    assert_eq!(error_code(&limit_resp), "PRECONDITION_FAILED");

    // Docker preview with tag
    let docker_create = trpc_mutate(server.addr, "previewDeployment.create", json!({
        "applicationId": "app-docker",
        "tag": "v1.2.3-rc.1",
    }), &owner_a).await;
    let _docker_preview_id = unwrap_result(&docker_create)["previewDeploymentId"].as_str().expect("docker id");

    // all
    let all_resp = trpc_query(server.addr, "previewDeployment.all", json!({ "applicationId": "app-git" }), &owner_a).await;
    let all_list = unwrap_result(&all_resp).as_array().expect("array");
    assert_eq!(all_list.len(), 2);
    assert!(all_list[0]["domain"].is_object());
    assert!(all_list[0]["deployments"].is_array());

    // one
    let one_resp = trpc_query(server.addr, "previewDeployment.one", json!({ "previewDeploymentId": preview_id }), &owner_a).await;
    let one_obj = unwrap_result(&one_resp);
    assert_eq!(one_obj["previewDeploymentId"].as_str(), Some(preview_id.as_str()));
    assert_eq!(one_obj["branch"].as_str(), Some("feat/login"));
    assert_eq!(one_obj["application"]["applicationId"].as_str(), Some("app-git"));

    // deploy
    let deploy_resp = trpc_mutate(server.addr, "previewDeployment.deploy", json!({ "previewDeploymentId": preview_id }), &owner_a).await;
    assert_eq!(unwrap_result(&deploy_resp), &json!(true));

    // redeploy validation
    let bad_redeploy = trpc_mutate(server.addr, "previewDeployment.redeploy", json!({
        "previewDeploymentId": preview_id,
        "title": "bad\x07title",
    }), &owner_a).await;
    assert_eq!(error_code(&bad_redeploy), "BAD_REQUEST");

    // redeploy
    let redeploy_resp = trpc_mutate(server.addr, "previewDeployment.redeploy", json!({
        "previewDeploymentId": preview_id,
        "title": "Manual Preview Rebuild",
        "description": "Triggered by test",
    }), &owner_a).await;
    assert_eq!(unwrap_result(&redeploy_resp), &json!(true));

    // Wait briefly for queue worker to capture jobs
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    {
        let jobs = server.captured_jobs.lock().unwrap();
        assert!(jobs.len() >= 5, "expected queued preview jobs, got {}", jobs.len());
        assert!(jobs.iter().any(|j| j.data.payload.get("type") == Some(&json!("redeploy")) && j.data.payload.get("applicationType") == Some(&json!("application-preview"))));
    }

    // --- 3. Cross-org NOT_FOUND on all 6 procedures ---
    assert_eq!(error_code(&trpc_query(server.addr, "previewDeployment.all", json!({ "applicationId": "app-git" }), &owner_b).await), "NOT_FOUND");
    assert_eq!(error_code(&trpc_query(server.addr, "previewDeployment.one", json!({ "previewDeploymentId": preview_id }), &owner_b).await), "NOT_FOUND");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.create", json!({ "applicationId": "app-git", "branch": "evil" }), &owner_b).await), "NOT_FOUND");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.deploy", json!({ "previewDeploymentId": preview_id }), &owner_b).await), "NOT_FOUND");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.redeploy", json!({ "previewDeploymentId": preview_id }), &owner_b).await), "NOT_FOUND");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.delete", json!({ "previewDeploymentId": preview_id }), &owner_b).await), "NOT_FOUND");

    // --- 4. Member RBAC ---
    // No access -> FORBIDDEN on all 6
    assert_eq!(error_code(&trpc_query(server.addr, "previewDeployment.all", json!({ "applicationId": "app-git" }), &member_no_access).await), "FORBIDDEN");
    assert_eq!(error_code(&trpc_query(server.addr, "previewDeployment.one", json!({ "previewDeploymentId": preview_id }), &member_no_access).await), "FORBIDDEN");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.create", json!({ "applicationId": "app-git", "branch": "x" }), &member_no_access).await), "FORBIDDEN");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.deploy", json!({ "previewDeploymentId": preview_id }), &member_no_access).await), "FORBIDDEN");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.redeploy", json!({ "previewDeploymentId": preview_id }), &member_no_access).await), "FORBIDDEN");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.delete", json!({ "previewDeploymentId": preview_id }), &member_no_access).await), "FORBIDDEN");

    // Member with accessedServices but canCreateServices = false:
    // read/deploy/redeploy allowed; create/delete FORBIDDEN
    assert_eq!(trpc_query(server.addr, "previewDeployment.all", json!({ "applicationId": "app-git" }), &member_read_deploy).await.status, 200);
    assert_eq!(trpc_query(server.addr, "previewDeployment.one", json!({ "previewDeploymentId": preview_id }), &member_read_deploy).await.status, 200);
    assert_eq!(trpc_mutate(server.addr, "previewDeployment.deploy", json!({ "previewDeploymentId": preview_id }), &member_read_deploy).await.status, 200);
    assert_eq!(trpc_mutate(server.addr, "previewDeployment.redeploy", json!({ "previewDeploymentId": preview_id }), &member_read_deploy).await.status, 200);
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.create", json!({ "applicationId": "app-git", "branch": "feat/mem" }), &member_read_deploy).await), "FORBIDDEN");
    assert_eq!(error_code(&trpc_mutate(server.addr, "previewDeployment.delete", json!({ "previewDeploymentId": preview_id }), &member_read_deploy).await), "FORBIDDEN");

    // Member with accessedServices AND canCreateServices = true can delete preview2
    let del2 = trpc_mutate(server.addr, "previewDeployment.delete", json!({ "previewDeploymentId": preview2_id }), &member_full).await;
    assert_eq!(unwrap_result(&del2), &json!(true));

    // Delete preview1 as owner
    let del1 = trpc_mutate(server.addr, "previewDeployment.delete", json!({ "previewDeploymentId": preview_id }), &owner_a).await;
    assert_eq!(unwrap_result(&del1), &json!(true));

    // Confirm preview, domain, and deployment rows are cleaned up
    let rem_preview: i64 = sqlx::query_scalar(r#"SELECT COUNT(*)::bigint FROM "preview_deployments" WHERE "previewDeploymentId" = $1"#)
        .bind(&preview_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let rem_domain: i64 = sqlx::query_scalar(r#"SELECT COUNT(*)::bigint FROM "domain" WHERE "previewDeploymentId" = $1"#)
        .bind(&preview_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let rem_dep: i64 = sqlx::query_scalar(r#"SELECT COUNT(*)::bigint FROM "deployment" WHERE "previewDeploymentId" = $1"#)
        .bind(&preview_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rem_preview, 0);
    assert_eq!(rem_domain, 0);
    assert_eq!(rem_dep, 0);

    server.handle.abort();
    let _ = server.services;
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn notifications_extra_crud_encryption_ssrf_rbac_and_mock_http() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => {
            eprintln!("skipping notifications_extra_crud_encryption_ssrf_rbac_and_mock_http: TEST_DATABASE_URL unset");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner_a = seed_org_and_user(&pool, "org-na", "user-na", "na@example.com", "owner", &[], &[], &[], true).await;
    let owner_b = seed_org_and_user(&pool, "org-nb", "user-nb", "nb@example.com", "owner", &[], &[], &[], true).await;
    let member_a = seed_org_and_user(&pool, "org-na", "mem-na", "mna@example.com", "member", &[], &[], &[], false).await;

    // Spin up a local mock HTTP server for test*Connection procedures
    type CapturedRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let captured_paths: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_paths);
    let mock_app = axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
        let cap_clone = Arc::clone(&cap_clone);
        async move {
            let path = req.uri().path().to_owned();
            let auth = req
                .headers()
                .get("authorization")
                .or_else(|| req.headers().get("x-gotify-key"))
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            cap_clone.lock().unwrap().push((path, auth));
            axum::http::StatusCode::OK
        }
    });
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });
    let mock_base = format!("http://{mock_addr}");

    // --- 1. SSRF rejection on Slack, Discord, Gotify, Ntfy ---
    let ssrf_urls = [
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://[64:ff9b::169.254.169.254]/",
        "http://2852039166/",
    ];
    for bad in ssrf_urls {
        let r = trpc_mutate(server.addr, "notification.createSlack", json!({
            "name": "bad-slack", "webhookUrl": bad, "channel": "#ops"
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createSlack SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.testSlackConnection", json!({
            "webhookUrl": bad, "channel": "#ops"
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testSlackConnection SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.createDiscord", json!({
            "name": "bad-discord", "webhookUrl": bad, "decoration": true
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createDiscord SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.createGotify", json!({
            "name": "bad-gotify", "serverUrl": bad, "appToken": "tok", "priority": 5
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createGotify SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.testGotifyConnection", json!({
            "serverUrl": bad, "appToken": "tok", "priority": 5
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testGotifyConnection SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.createNtfy", json!({
            "name": "bad-ntfy", "serverUrl": bad, "topic": "alerts", "priority": 3
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createNtfy SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.testNtfyConnection", json!({
            "serverUrl": bad, "topic": "alerts", "priority": 3
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testNtfyConnection SSRF {bad}");
    }

    // --- 2. CRUD & enc:v1: encryption & zero secret leakage for all 6 providers ---
    // Slack
    let slack_secret = format!("{mock_base}/slack/secret-hook-123");
    let r = trpc_mutate(server.addr, "notification.createSlack", json!({
        "name": "Ops Slack", "appDeploy": true, "webhookUrl": slack_secret, "channel": "#ops"
    }), &owner_a).await;
    let slack_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(&slack_secret), "slack webhook leaked in response");
    assert!(!r.raw_body.contains("enc:v1:"), "enc:v1: leaked in response");
    let slack_nid = slack_created["notificationId"].as_str().unwrap().to_owned();
    let slack_id = slack_created["slackId"].as_str().unwrap().to_owned();
    let db_slack_wh: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "slack" WHERE "slackId" = $1"#)
        .bind(&slack_id).fetch_one(&pool).await.unwrap();
    assert!(db_slack_wh.starts_with("enc:v1:"), "slack.webhookUrl must be encrypted");

    // Update Slack preserving webhookUrl (omit field)
    let r = trpc_mutate(server.addr, "notification.updateSlack", json!({
        "notificationId": slack_nid, "slackId": slack_id, "name": "Ops Slack 2", "channel": "#deploys"
    }), &owner_a).await;
    let slack_updated = unwrap_result(&r);
    assert_eq!(slack_updated["name"].as_str(), Some("Ops Slack 2"));
    assert_eq!(slack_updated["slack"]["channel"].as_str(), Some("#deploys"));
    let db_slack_wh2: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "slack" WHERE "slackId" = $1"#)
        .bind(&slack_id).fetch_one(&pool).await.unwrap();
    assert_eq!(db_slack_wh, db_slack_wh2, "omitted webhookUrl must be preserved");

    // Update Slack with SSRF URL rejected
    let r = trpc_mutate(server.addr, "notification.updateSlack", json!({
        "notificationId": slack_nid, "slackId": slack_id, "webhookUrl": "http://169.254.169.254/hook"
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    // Discord
    let discord_secret = format!("{mock_base}/discord/secret-hook-456");
    let r = trpc_mutate(server.addr, "notification.createDiscord", json!({
        "name": "Ops Discord", "webhookUrl": discord_secret, "decoration": true
    }), &owner_a).await;
    let discord_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(&discord_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let discord_nid = discord_created["notificationId"].as_str().unwrap().to_owned();
    let discord_id = discord_created["discordId"].as_str().unwrap().to_owned();
    let db_discord_wh: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "discord" WHERE "discordId" = $1"#)
        .bind(&discord_id).fetch_one(&pool).await.unwrap();
    assert!(db_discord_wh.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateDiscord", json!({
        "notificationId": discord_nid, "discordId": discord_id, "decoration": false
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r)["discord"]["decoration"], json!(false));

    // Telegram
    let tg_secret = "123456:ABC-telegram-secret-token";
    let r = trpc_mutate(server.addr, "notification.createTelegram", json!({
        "name": "Ops TG", "botToken": tg_secret, "chatId": "-100999", "messageThreadId": "7"
    }), &owner_a).await;
    let tg_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(tg_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let tg_nid = tg_created["notificationId"].as_str().unwrap().to_owned();
    let tg_id = tg_created["telegramId"].as_str().unwrap().to_owned();
    let db_tg_tok: String = sqlx::query_scalar(r#"SELECT "botToken" FROM "telegram" WHERE "telegramId" = $1"#)
        .bind(&tg_id).fetch_one(&pool).await.unwrap();
    assert!(db_tg_tok.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateTelegram", json!({
        "notificationId": tg_nid, "telegramId": tg_id, "chatId": "-100888"
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r)["telegram"]["chatId"].as_str(), Some("-100888"));
    assert!(!r.raw_body.contains("enc:v1:"));

    // Gotify
    let gotify_secret = "gotify-secret-token-xyz";
    let r = trpc_mutate(server.addr, "notification.createGotify", json!({
        "name": "Ops Gotify", "serverUrl": mock_base, "appToken": gotify_secret, "priority": 7, "decoration": true
    }), &owner_a).await;
    let gotify_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(gotify_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let gotify_nid = gotify_created["notificationId"].as_str().unwrap().to_owned();
    let gotify_id = gotify_created["gotifyId"].as_str().unwrap().to_owned();
    let db_gotify_tok: String = sqlx::query_scalar(r#"SELECT "appToken" FROM "gotify" WHERE "gotifyId" = $1"#)
        .bind(&gotify_id).fetch_one(&pool).await.unwrap();
    assert!(db_gotify_tok.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateGotify", json!({
        "notificationId": gotify_nid, "gotifyId": gotify_id, "priority": 8
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r)["gotify"]["priority"], json!(8));

    // Ntfy
    let ntfy_secret = "tk_ntfy_secret_token";
    let r = trpc_mutate(server.addr, "notification.createNtfy", json!({
        "name": "Ops Ntfy", "serverUrl": mock_base, "topic": "deploys", "accessToken": ntfy_secret, "priority": 4
    }), &owner_a).await;
    let ntfy_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(ntfy_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let ntfy_nid = ntfy_created["notificationId"].as_str().unwrap().to_owned();
    let ntfy_id = ntfy_created["ntfyId"].as_str().unwrap().to_owned();
    let db_ntfy_tok: Option<String> = sqlx::query_scalar(r#"SELECT "accessToken" FROM "ntfy" WHERE "ntfyId" = $1"#)
        .bind(&ntfy_id).fetch_one(&pool).await.unwrap();
    assert!(db_ntfy_tok.as_deref().unwrap().starts_with("enc:v1:"));
    // Clear accessToken via explicit null
    let r = trpc_mutate(server.addr, "notification.updateNtfy", json!({
        "notificationId": ntfy_nid, "ntfyId": ntfy_id, "accessToken": null
    }), &owner_a).await;
    assert_eq!(r.status, 200);
    let db_ntfy_tok_cleared: Option<String> = sqlx::query_scalar(r#"SELECT "accessToken" FROM "ntfy" WHERE "ntfyId" = $1"#)
        .bind(&ntfy_id).fetch_one(&pool).await.unwrap();
    assert!(db_ntfy_tok_cleared.is_none());

    // Pushover (emergency priority validation + CRUD)
    let r = trpc_mutate(server.addr, "notification.createPushover", json!({
        "name": "Bad Pushover", "userKey": "uk", "apiToken": "at", "priority": 2
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    let po_uk = "pushover-user-key-secret";
    let po_at = "pushover-api-token-secret";
    let r = trpc_mutate(server.addr, "notification.createPushover", json!({
        "name": "Ops Pushover", "userKey": po_uk, "apiToken": po_at, "priority": 2, "retry": 60, "expire": 3600
    }), &owner_a).await;
    let po_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(po_uk));
    assert!(!r.raw_body.contains(po_at));
    assert!(!r.raw_body.contains("enc:v1:"));
    let po_nid = po_created["notificationId"].as_str().unwrap().to_owned();
    let po_id = po_created["pushoverId"].as_str().unwrap().to_owned();
    let (db_uk, db_at): (String, String) = sqlx::query_as(
        r#"SELECT "userKey", "apiToken" FROM "pushover" WHERE "pushoverId" = $1"#,
    ).bind(&po_id).fetch_one(&pool).await.unwrap();
    assert!(db_uk.starts_with("enc:v1:"));
    assert!(db_at.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updatePushover", json!({
        "notificationId": po_nid, "pushoverId": po_id, "priority": 1
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r)["pushover"]["priority"], json!(1));

    // --- 3. Cross-org NOT_FOUND on update* ---
    for (proc_name, payload) in [
        ("notification.updateSlack", json!({ "notificationId": slack_nid, "slackId": slack_id })),
        ("notification.updateDiscord", json!({ "notificationId": discord_nid, "discordId": discord_id })),
        ("notification.updateTelegram", json!({ "notificationId": tg_nid, "telegramId": tg_id })),
        ("notification.updateGotify", json!({ "notificationId": gotify_nid, "gotifyId": gotify_id })),
        ("notification.updateNtfy", json!({ "notificationId": ntfy_nid, "ntfyId": ntfy_id })),
        ("notification.updatePushover", json!({ "notificationId": po_nid, "pushoverId": po_id })),
    ] {
        let r = trpc_mutate(server.addr, proc_name, payload, &owner_b).await;
        assert_eq!(error_code(&r), "NOT_FOUND", "cross-org {proc_name}");
    }

    // --- 4. Member RBAC FORBIDDEN ---
    let r = trpc_mutate(server.addr, "notification.createSlack", json!({
        "name": "no", "webhookUrl": slack_secret, "channel": "#ops"
    }), &member_a).await;
    assert_eq!(error_code(&r), "FORBIDDEN");
    let r = trpc_mutate(server.addr, "notification.testGotifyConnection", json!({
        "serverUrl": mock_base, "appToken": "tok", "priority": 5
    }), &member_a).await;
    assert_eq!(error_code(&r), "FORBIDDEN");

    // --- 5. Live test*Connection against local mock server ---
    let r = trpc_mutate(server.addr, "notification.testSlackConnection", json!({
        "webhookUrl": format!("{mock_base}/slack/test"), "channel": "#ops"
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let r = trpc_mutate(server.addr, "notification.testDiscordConnection", json!({
        "webhookUrl": format!("{mock_base}/discord/test"), "decoration": true
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let r = trpc_mutate(server.addr, "notification.testGotifyConnection", json!({
        "serverUrl": mock_base, "appToken": "g-key-123", "priority": 5
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let r = trpc_mutate(server.addr, "notification.testNtfyConnection", json!({
        "serverUrl": mock_base, "topic": "alerts", "accessToken": "n-tok-123", "priority": 3
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let paths = captured_paths.lock().unwrap().clone();
    assert!(paths.iter().any(|(p, _)| p == "/slack/test"));
    assert!(paths.iter().any(|(p, _)| p == "/discord/test"));
    assert!(paths.iter().any(|(p, h)| p == "/message" && h.as_deref() == Some("g-key-123")));
    assert!(paths.iter().any(|(p, h)| p == "/alerts" && h.as_deref() == Some("Bearer n-tok-123")));

    mock_handle.abort();
    server.handle.abort();
    let _ = server.services;
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn notifications_batch_b_crud_encryption_ssrf_injection_rbac_and_mock_http() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => {
            eprintln!("skipping notifications_batch_b_crud_encryption_ssrf_injection_rbac_and_mock_http: TEST_DATABASE_URL unset");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let server = spawn_server(pool.clone()).await;

    let owner_a = seed_org_and_user(&pool, "org-nb-a", "user-nb-a", "nba@example.com", "owner", &[], &[], &[], true).await;
    let owner_b = seed_org_and_user(&pool, "org-nb-b", "user-nb-b", "nbb@example.com", "owner", &[], &[], &[], true).await;
    let member_a = seed_org_and_user(&pool, "org-nb-a", "mem-nb-a", "mnba@example.com", "member", &[], &[], &[], false).await;

    type CapturedB = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let captured: CapturedB = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let mock_app = axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
        let cap_clone = Arc::clone(&cap_clone);
        async move {
            let path = req.uri().path().to_owned();
            let custom_hdr = req
                .headers()
                .get("x-custom-secret")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            cap_clone.lock().unwrap().push((path, custom_hdr));
            axum::http::StatusCode::OK
        }
    });
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });
    let mock_base = format!("http://{mock_addr}");

    // --- 1. SSRF rejection on Mattermost, Teams, Lark, Custom ---
    let ssrf_urls = [
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://[64:ff9b::169.254.169.254]/",
        "http://2852039166/",
    ];
    for bad in ssrf_urls {
        let r = trpc_mutate(server.addr, "notification.createMattermost", json!({
            "name": "bad-mm", "webhookUrl": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createMattermost SSRF {bad}");
        let r = trpc_mutate(server.addr, "notification.testMattermostConnection", json!({
            "webhookUrl": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testMattermostConnection SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.createTeams", json!({
            "name": "bad-teams", "webhookUrl": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createTeams SSRF {bad}");
        let r = trpc_mutate(server.addr, "notification.testTeamsConnection", json!({
            "webhookUrl": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testTeamsConnection SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.createLark", json!({
            "name": "bad-lark", "webhookUrl": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createLark SSRF {bad}");
        let r = trpc_mutate(server.addr, "notification.testLarkConnection", json!({
            "webhookUrl": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testLarkConnection SSRF {bad}");

        let r = trpc_mutate(server.addr, "notification.createCustom", json!({
            "name": "bad-custom", "endpoint": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createCustom SSRF {bad}");
        let r = trpc_mutate(server.addr, "notification.testCustomConnection", json!({
            "endpoint": bad
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testCustomConnection SSRF {bad}");
    }

    // --- 2. Header injection & forbidden headers on Custom ---
    for bad_headers in [
        json!({ "X-Evil\r\nInjected": "1" }),
        json!({ "X-Evil": "val\r\nInjected: 1" }),
        json!({ "X-Evil": "val\0nul" }),
        json!({ "Host": "evil.example.com" }),
        json!({ "Content-Length": "999" }),
    ] {
        let r = trpc_mutate(server.addr, "notification.createCustom", json!({
            "name": "bad-hdr", "endpoint": format!("{mock_base}/custom"), "headers": bad_headers
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "createCustom bad headers {bad_headers}");
        let r = trpc_mutate(server.addr, "notification.testCustomConnection", json!({
            "endpoint": format!("{mock_base}/custom"), "headers": bad_headers
        }), &owner_a).await;
        assert_eq!(error_code(&r), "BAD_REQUEST", "testCustomConnection bad headers {bad_headers}");
    }

    // --- 3. CRLF / invalid email rejection on Resend ---
    let r = trpc_mutate(server.addr, "notification.createResend", json!({
        "name": "bad-resend", "apiKey": "re_test_123", "fromAddress": "bad\r\n@example.com", "toAddresses": ["ok@example.com"]
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");
    let r = trpc_mutate(server.addr, "notification.createResend", json!({
        "name": "bad-resend2", "apiKey": "re_test_123", "fromAddress": "ok@example.com", "toAddresses": ["bad\n@example.com"]
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");
    let r = trpc_mutate(server.addr, "notification.testResendConnection", json!({
        "apiKey": "re_test_123", "fromAddress": "not-an-email", "toAddresses": ["ok@example.com"]
    }), &owner_a).await;
    assert_eq!(error_code(&r), "BAD_REQUEST");

    // --- 4. CRUD & enc:v1: encryption & zero secret leakage ---
    // Mattermost
    let mm_secret = format!("{mock_base}/mm/secret-123");
    let r = trpc_mutate(server.addr, "notification.createMattermost", json!({
        "name": "Ops MM", "webhookUrl": mm_secret, "channel": "ops", "username": "Dogploy"
    }), &owner_a).await;
    let mm_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(&mm_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let mm_nid = mm_created["notificationId"].as_str().unwrap().to_owned();
    let mm_id = mm_created["mattermostId"].as_str().unwrap().to_owned();
    let db_mm_wh: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "mattermost" WHERE "mattermostId" = $1"#)
        .bind(&mm_id).fetch_one(&pool).await.unwrap();
    assert!(db_mm_wh.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateMattermost", json!({
        "notificationId": mm_nid, "mattermostId": mm_id, "name": "Ops MM 2", "channel": "deploys"
    }), &owner_a).await;
    let mm_updated = unwrap_result(&r);
    assert_eq!(mm_updated["name"].as_str(), Some("Ops MM 2"));
    assert_eq!(mm_updated["mattermost"]["channel"].as_str(), Some("deploys"));
    let db_mm_wh2: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "mattermost" WHERE "mattermostId" = $1"#)
        .bind(&mm_id).fetch_one(&pool).await.unwrap();
    assert_eq!(db_mm_wh, db_mm_wh2, "omitted mattermost webhookUrl must be preserved");

    // Teams
    let teams_secret = format!("{mock_base}/teams/secret-456");
    let r = trpc_mutate(server.addr, "notification.createTeams", json!({
        "name": "Ops Teams", "webhookUrl": teams_secret
    }), &owner_a).await;
    let teams_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(&teams_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let teams_nid = teams_created["notificationId"].as_str().unwrap().to_owned();
    let teams_id = teams_created["teamsId"].as_str().unwrap().to_owned();
    let db_teams_wh: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "teams" WHERE "teamsId" = $1"#)
        .bind(&teams_id).fetch_one(&pool).await.unwrap();
    assert!(db_teams_wh.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateTeams", json!({
        "notificationId": teams_nid, "teamsId": teams_id, "name": "Ops Teams 2"
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r)["name"].as_str(), Some("Ops Teams 2"));

    // Lark
    let lark_secret = format!("{mock_base}/lark/secret-789");
    let r = trpc_mutate(server.addr, "notification.createLark", json!({
        "name": "Ops Lark", "webhookUrl": lark_secret
    }), &owner_a).await;
    let lark_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(&lark_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let lark_nid = lark_created["notificationId"].as_str().unwrap().to_owned();
    let lark_id = lark_created["larkId"].as_str().unwrap().to_owned();
    let db_lark_wh: String = sqlx::query_scalar(r#"SELECT "webhookUrl" FROM "lark" WHERE "larkId" = $1"#)
        .bind(&lark_id).fetch_one(&pool).await.unwrap();
    assert!(db_lark_wh.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateLark", json!({
        "notificationId": lark_nid, "larkId": lark_id, "name": "Ops Lark 2"
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r)["name"].as_str(), Some("Ops Lark 2"));

    // Resend
    let resend_secret = "re_super_secret_api_key_999";
    let r = trpc_mutate(server.addr, "notification.createResend", json!({
        "name": "Ops Resend", "apiKey": resend_secret, "fromAddress": "noreply@example.com", "toAddresses": ["ops@example.com"]
    }), &owner_a).await;
    let resend_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(resend_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let resend_nid = resend_created["notificationId"].as_str().unwrap().to_owned();
    let resend_id = resend_created["resendId"].as_str().unwrap().to_owned();
    let db_resend_key: String = sqlx::query_scalar(r#"SELECT "apiKey" FROM "resend" WHERE "resendId" = $1"#)
        .bind(&resend_id).fetch_one(&pool).await.unwrap();
    assert!(db_resend_key.starts_with("enc:v1:"));
    let r = trpc_mutate(server.addr, "notification.updateResend", json!({
        "notificationId": resend_nid, "resendId": resend_id, "toAddresses": ["ops@example.com", "sec@example.com"]
    }), &owner_a).await;
    let resend_updated = unwrap_result(&r);
    assert!(!r.raw_body.contains("enc:v1:"));
    assert_eq!(resend_updated["resend"]["toAddresses"].as_array().unwrap().len(), 2);

    // Custom
    let custom_secret = format!("{mock_base}/custom/secret-000");
    let custom_hdr_secret = "bearer-custom-token-abc";
    let r = trpc_mutate(server.addr, "notification.createCustom", json!({
        "name": "Ops Custom", "endpoint": custom_secret, "headers": { "X-Custom-Secret": custom_hdr_secret }
    }), &owner_a).await;
    let custom_created = unwrap_result(&r);
    assert!(!r.raw_body.contains(&custom_secret));
    assert!(!r.raw_body.contains(custom_hdr_secret));
    assert!(!r.raw_body.contains("enc:v1:"));
    let custom_nid = custom_created["notificationId"].as_str().unwrap().to_owned();
    let custom_id = custom_created["customId"].as_str().unwrap().to_owned();
    let (db_custom_ep, db_custom_hdr): (String, Option<Value>) = sqlx::query_as(
        r#"SELECT "endpoint", "headers" FROM "custom" WHERE "customId" = $1"#,
    ).bind(&custom_id).fetch_one(&pool).await.unwrap();
    assert!(db_custom_ep.starts_with("enc:v1:"));
    assert!(db_custom_hdr.as_ref().and_then(Value::as_str).unwrap().starts_with("enc:v1:"));
    // Clear custom.headers via explicit null
    let r = trpc_mutate(server.addr, "notification.updateCustom", json!({
        "notificationId": custom_nid, "customId": custom_id, "headers": null
    }), &owner_a).await;
    assert_eq!(r.status, 200);
    let db_custom_hdr_cleared: Option<Value> = sqlx::query_scalar(r#"SELECT "headers" FROM "custom" WHERE "customId" = $1"#)
        .bind(&custom_id).fetch_one(&pool).await.unwrap();
    assert!(db_custom_hdr_cleared.is_none());

    // --- 5. Cross-org NOT_FOUND on all 5 update* ---
    for (proc_name, payload) in [
        ("notification.updateMattermost", json!({ "notificationId": mm_nid, "mattermostId": mm_id })),
        ("notification.updateTeams", json!({ "notificationId": teams_nid, "teamsId": teams_id })),
        ("notification.updateLark", json!({ "notificationId": lark_nid, "larkId": lark_id })),
        ("notification.updateResend", json!({ "notificationId": resend_nid, "resendId": resend_id })),
        ("notification.updateCustom", json!({ "notificationId": custom_nid, "customId": custom_id })),
    ] {
        let r = trpc_mutate(server.addr, proc_name, payload, &owner_b).await;
        assert_eq!(error_code(&r), "NOT_FOUND", "cross-org {proc_name}");
    }

    // --- 6. Member RBAC FORBIDDEN ---
    let r = trpc_mutate(server.addr, "notification.createMattermost", json!({
        "name": "no", "webhookUrl": mm_secret
    }), &member_a).await;
    assert_eq!(error_code(&r), "FORBIDDEN");
    let r = trpc_mutate(server.addr, "notification.testCustomConnection", json!({
        "endpoint": format!("{mock_base}/custom/test")
    }), &member_a).await;
    assert_eq!(error_code(&r), "FORBIDDEN");

    // --- 7. Live test*Connection against local mock server ---
    let r = trpc_mutate(server.addr, "notification.testMattermostConnection", json!({
        "webhookUrl": format!("{mock_base}/mm/test"), "channel": "alerts", "username": "Bot"
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let r = trpc_mutate(server.addr, "notification.testTeamsConnection", json!({
        "webhookUrl": format!("{mock_base}/teams/test")
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let r = trpc_mutate(server.addr, "notification.testLarkConnection", json!({
        "webhookUrl": format!("{mock_base}/lark/test")
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let r = trpc_mutate(server.addr, "notification.testCustomConnection", json!({
        "endpoint": format!("{mock_base}/custom/test"),
        "headers": { "X-Custom-Secret": "tok-b-123" }
    }), &owner_a).await;
    assert_eq!(unwrap_result(&r), &json!(true));

    let paths = captured.lock().unwrap().clone();
    assert!(paths.iter().any(|(p, _)| p == "/mm/test"));
    assert!(paths.iter().any(|(p, _)| p == "/teams/test"));
    assert!(paths.iter().any(|(p, _)| p == "/lark/test"));
    assert!(paths.iter().any(|(p, h)| p == "/custom/test" && h.as_deref() == Some("tok-b-123")));

    mock_handle.abort();
    server.handle.abort();
    let _ = server.services;
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
