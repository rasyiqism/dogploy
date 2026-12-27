use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher, ENCRYPTION_PREFIX};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::{cancel_stale_deployments, DeploymentQueue};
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

const TEST_SECRET: &str = "e2e-phase1a1-test-secret-do-not-use-in-production-0123456789abcd";
const TEST_PASS: &str = "Str0ng!Pass#2026";

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == target)
            .map(|(_, v)| v.as_str())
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
    let db_name = format!("dogploy_e2e_1a1_{}_{}", std::process::id(), nanos);

    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create temp database");
    admin_pool.close().await;

    let db_url = replace_database_in_url(admin_url, &db_name);
    let pool = connect_pool(&DbConfig {
        database_url: db_url,
        min_connections: 1,
        max_connections: 12,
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

async fn spawn_test_server(
    pool: PgPool,
    trust_proxy: bool,
    public_url: Option<String>,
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
    let auth = Arc::new(
        AuthState::new(pool.clone(), TEST_SECRET, false)
            .expect("auth")
            .with_trust_proxy(trust_proxy),
    );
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
        BasePaths::new("/tmp/dogploy-e2e-1a1-test"),
        trust_proxy,
    ));
    let trpc = Arc::new(build_trpc_router(Arc::clone(&services)));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(
        Arc::clone(&services),
        trpc,
        public_url,
        "127.0.0.1".to_owned(),
        addr.port(),
    );
    let app = build_app(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (format!("127.0.0.1:{}", addr.port()), services, handle)
}

async fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    let mut payload = req.into_bytes();
    payload.extend_from_slice(body);
    stream.write_all(&payload).await.expect("write request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("http header separator missing for {method} {path} (raw len={}, text={:?})", raw.len(), String::from_utf8_lossy(&raw)));
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }

    RawResponse {
        status,
        headers: resp_headers,
        body: raw[split + 4..].to_vec(),
    }
}

async fn trpc_query(addr: &str, procedure: &str, input: Option<Value>, cookie: &str) -> RawResponse {
    let path = match input {
        Some(v) => {
            let envelope = json!({ "json": v });
            let serialized = serde_json::to_string(&envelope).unwrap();
            let encoded = urlencoding::encode(&serialized);
            format!("/api/trpc/{procedure}?input={encoded}")
        }
        None => format!("/api/trpc/{procedure}"),
    };
    send_http(addr, "GET", &path, &[("Cookie", cookie)], &[]).await
}

async fn trpc_mutation(addr: &str, procedure: &str, input: Value, cookie: &str) -> RawResponse {
    let body = serde_json::to_vec(&json!({ "json": input })).unwrap();
    send_http(
        addr,
        "POST",
        &format!("/api/trpc/{procedure}"),
        &[("Cookie", cookie), ("Content-Type", "application/json")],
        &body,
    )
    .await
}

fn rand_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&nanos.to_le_bytes());
    URL_SAFE_NO_PAD.encode(raw)
}

async fn seed_user_and_org(pool: &PgPool, email: &str, org_name: &str) -> (String, String, String) {
    let user_id = format!("usr_{}", rand_id());
    let org_id = format!("org_{}", rand_id());
    let member_id = format!("mem_{}", rand_id());
    let session_id = format!("ses_{}", rand_id());
    let token = format!("tok_{}", rand_id());
    let now = Utc::now().naive_utc();
    let expires = (Utc::now() + ChronoDuration::hours(24)).naive_utc();
    let hash = hash_password(TEST_PASS).expect("hash password");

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
    .bind(&user_id)
    .bind(email)
    .bind(&created)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"
        INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
        VALUES ($1, $2, 'credential', $2, $3, $4, $4)
        "#,
    )
    .bind(format!("acc_{}", rand_id()))
    .bind(&user_id)
    .bind(&hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert account");

    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "owner_id", "created_at")
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(&org_id)
    .bind(org_name)
    .bind(format!("slug-{}", rand_id().to_lowercase()))
    .bind(&user_id)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
        VALUES ($1, $2, $3, 'owner', $4, true)
        "#,
    )
    .bind(&member_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert member");

    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
        VALUES ($1, $2, $3, $4, $4, $5, $6)
        "#,
    )
    .bind(&session_id)
    .bind(expires)
    .bind(&token)
    .bind(now)
    .bind(&user_id)
    .bind(&org_id)
    .execute(pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(&token, TEST_SECRET);
    let encoded = urlencoding::encode(&signed);
    let cookie = format!("{SESSION_COOKIE_NAME}={encoded}");
    (user_id, org_id, cookie)
}

#[derive(Clone)]
struct FakeServerSsh {
    authorized_key: PublicKey,
}

impl server::Server for FakeServerSsh {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for FakeServerSsh {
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
        let cmd = String::from_utf8_lossy(data);
        session.channel_success(channel)?;

        let out = if cmd.trim() == "echo ok" {
            "ok\n".to_owned()
        } else if cmd.contains("isDokployNetworkInstalled") {
            json!({
                "docker": { "version": "28.5.0", "enabled": true },
                "rclone": { "version": "1.68.0", "enabled": true },
                "nixpacks": { "version": "0.0.0", "enabled": false },
                "buildpacks": { "version": "0.0.0", "enabled": false },
                "railpack": { "version": "0.0.0", "enabled": false },
                "traefik": { "version": "3.6.7", "enabled": true },
                "isDokployNetworkInstalled": true,
                "isSwarmInstalled": true,
                "isMainDirectoryInstalled": true,
                "privilegeMode": "root",
                "dockerGroupMember": true
            })
            .to_string()
                + "\n"
        } else if cmd.contains("fail2banStatus") {
            json!({
                "ufw": { "installed": true, "active": true, "defaultIncoming": "deny" },
                "ssh": { "enabled": true, "keyAuth": true, "permitRootLogin": "prohibit-password", "passwordAuth": "no", "usePam": "yes" },
                "fail2ban": { "installed": true, "enabled": true, "active": true, "sshEnabled": "true", "sshMode": "normal" }
            })
            .to_string()
                + "\n"
        } else {
            "ok\n".to_owned()
        };

        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn spawn_fake_ssh(authorized_pubkey_openssh: &str) -> (u16, tokio::task::JoinHandle<()>) {
    let authorized_key = PublicKey::from_openssh(authorized_pubkey_openssh).expect("parse pubkey");
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let server_key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("host key");
    let mut config = server::Config::default();
    config.keys = vec![server_key];
    config.methods = MethodSet::from([russh::MethodKind::PublicKey].as_slice());
    config.auth_rejection_time = Duration::from_millis(50);
    config.inactivity_timeout = Some(Duration::from_secs(30));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let port = listener.local_addr().expect("ssh local addr").port();
    let mut srv = FakeServerSsh { authorized_key };
    let handle = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (port, handle)
}

#[tokio::test]
async fn e2e_phase1a1_full_onboarding_connect_race_ssh_and_recovery() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping e2e_phase1a1_full_onboarding_connect_race_ssh_and_recovery: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone(), true, None).await;

    // 1. Seed Org A & Org B owners
    let (_user_a, org_a, cookie_a) =
        seed_user_and_org(&pool, "owner-a@dogploy.test", "Org A").await;
    let (_user_b, _org_b, cookie_b) =
        seed_user_and_org(&pool, "owner-b@dogploy.test", "Org B").await;

    // 2. Project + default environment + tag + registry
    let proj_resp = trpc_mutation(
        &addr,
        "project.create",
        json!({ "name": "Phase1a1 App", "description": "E2E project" }),
        &cookie_a,
    )
    .await;
    assert_eq!(proj_resp.status, 200, "project.create failed: {}", proj_resp.text());
    let proj_data = proj_resp.trpc_data();
    let project_id = proj_data["project"]["projectId"]
        .as_str()
        .or_else(|| proj_data["projectId"].as_str())
        .expect("projectId")
        .to_owned();

    let envs_resp = trpc_query(
        &addr,
        "environment.byProjectId",
        Some(json!({ "projectId": project_id })),
        &cookie_a,
    )
    .await;
    assert_eq!(envs_resp.status, 200, "environment.byProjectId failed: {}", envs_resp.text());
    let envs = envs_resp.trpc_data();
    assert!(envs.as_array().is_some_and(|a| !a.is_empty()), "expected default env");

    let tag_resp = trpc_mutation(
        &addr,
        "tag.create",
        json!({ "name": "prod", "color": "#ff9900" }),
        &cookie_a,
    )
    .await;
    assert_eq!(tag_resp.status, 200, "tag.create failed: {}", tag_resp.text());

    let reg_resp = trpc_mutation(
        &addr,
        "registry.create",
        json!({
            "registryName": "GHCR",
            "username": "octocat",
            "password": "secret-registry-password",
            "registryUrl": "ghcr.io",
            "registryType": "cloud",
            "imagePrefix": "octocat"
        }),
        &cookie_a,
    )
    .await;
    assert_eq!(reg_resp.status, 200, "registry.create failed: {}", reg_resp.text());

    // 3. sshKey.generate (ed25519) + sshKey.create (verify encrypted at rest & never returned)
    let gen_resp = trpc_mutation(
        &addr,
        "sshKey.generate",
        json!({ "type": "ed25519" }),
        &cookie_a,
    )
    .await;
    assert_eq!(gen_resp.status, 200, "sshKey.generate failed: {}", gen_resp.text());
    let gen_keys = gen_resp.trpc_data();
    let priv_key = gen_keys["privateKey"].as_str().expect("privateKey").to_owned();
    let pub_key = gen_keys["publicKey"].as_str().expect("publicKey").to_owned();

    let key_resp = trpc_mutation(
        &addr,
        "sshKey.create",
        json!({
            "name": "e2e-vps-key",
            "publicKey": pub_key,
            "privateKey": priv_key,
        }),
        &cookie_a,
    )
    .await;
    assert_eq!(key_resp.status, 200, "sshKey.create failed: {}", key_resp.text());
    let key_data = key_resp.trpc_data();
    assert!(key_data.get("privateKey").is_none(), "privateKey must never be returned");
    let ssh_key_id = key_data["sshKeyId"].as_str().expect("sshKeyId").to_owned();

    let stored_priv: String =
        sqlx::query_scalar(r#"SELECT "privateKey" FROM "ssh-key" WHERE "sshKeyId" = $1"#)
            .bind(&ssh_key_id)
            .fetch_one(&pool)
            .await
            .expect("read stored private key");
    assert!(
        stored_priv.starts_with(ENCRYPTION_PREFIX),
        "privateKey must be enc:v1: encrypted at rest"
    );

    // 4. server.generateConnectCommand
    let cmd_resp = trpc_mutation(
        &addr,
        "server.generateConnectCommand",
        json!({
            "name": "connect-vps-1",
            "serverType": "deploy",
            "enableDockerCleanup": true,
            "onboarding": false
        }),
        &cookie_a,
    )
    .await;
    assert_eq!(
        cmd_resp.status,
        200,
        "server.generateConnectCommand failed: {}",
        cmd_resp.text()
    );
    let cmd_data = cmd_resp.trpc_data();
    let token = cmd_data["token"].as_str().expect("token").to_owned();
    let connect_ssh_key_id = cmd_data["sshKeyId"].as_str().expect("sshKeyId").to_owned();

    // 5. GET /api/connect/{token} -> ALWAYS HTTP 200 bash script, Cache-Control: no-store
    //    Also test host injection is rejected safely (never leaks injected shell metacharacters).
    let get_resp = send_http(
        &addr,
        "GET",
        &format!("/api/connect/{token}"),
        &[
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "panel.dogploy.test"),
        ],
        &[],
    )
    .await;
    assert_eq!(get_resp.status, 200);
    assert_eq!(
        get_resp.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(get_resp.header("cache-control"), Some("no-store"));
    let script = get_resp.text();
    assert!(script.starts_with("#!/usr/bin/env bash"), "got: {script}");
    assert!(
        script.contains("https://panel.dogploy.test/api/connect/"),
        "expected forwarded host in script: {script}"
    );

    let evil_host_resp = send_http(
        &addr,
        "GET",
        &format!("/api/connect/{token}"),
        &[("X-Forwarded-Host", "evil.test';id;#")],
        &[],
    )
    .await;
    assert_eq!(evil_host_resp.status, 200);
    assert!(
        !evil_host_resp.text().contains("evil.test"),
        "unsafe forwarded host must be rejected: {}",
        evil_host_resp.text()
    );

    // 6. Two CONCURRENT POST /api/connect/{token} -> EXACTLY 1 succeeds creating 1 server, 1 gets 409!
    let addr1 = addr.clone();
    let addr2 = addr.clone();
    let tok1 = token.clone();
    let tok2 = token.clone();
    let path1 = format!("/api/connect/{tok1}");
    let path2 = format!("/api/connect/{tok2}");
    let (post1, post2) = tokio::join!(
        send_http(
            &addr1,
            "POST",
            &path1,
            &[("X-Forwarded-For", "203.0.113.10")],
            &[],
        ),
        send_http(
            &addr2,
            "POST",
            &path2,
            &[("X-Forwarded-For", "203.0.113.11")],
            &[],
        ),
    );
    let mut statuses = [post1.status, post2.status];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [200, 409],
        "expected exactly one 200 and one 409, got [{}, {}] ({:?} / {:?})",
        post1.status,
        post2.status,
        post1.text(),
        post2.text()
    );

    let server_count: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "server" WHERE "sshKeyId" = $1"#)
            .bind(&connect_ssh_key_id)
            .fetch_one(&pool)
            .await
            .expect("count connected servers");
    assert_eq!(server_count, 1, "concurrent POST must create exactly 1 server");

    // Verify connectStatus reports the newly created server
    let status_resp = trpc_query(
        &addr,
        "server.connectStatus",
        Some(json!({ "sshKeyId": connect_ssh_key_id })),
        &cookie_a,
    )
    .await;
    assert_eq!(status_resp.status, 200);
    let connected_server_id = status_resp.trpc_data()["serverId"]
        .as_str()
        .expect("connected serverId")
        .to_owned();

    // 7. Reused GET /api/connect/{token} -> HTTP 200 bash error script
    let reused_get = send_http(&addr, "GET", &format!("/api/connect/{token}"), &[], &[]).await;
    assert_eq!(reused_get.status, 200);
    assert!(reused_get.text().contains("already used"), "got: {}", reused_get.text());
    assert!(reused_get.text().contains("exit 1"), "got: {}", reused_get.text());

    // 8. Tampered & expired tokens on GET /api/connect/{token} -> HTTP 200 bash error script
    let tampered_token = format!("{token}x");
    let tampered_get = send_http(
        &addr,
        "GET",
        &format!("/api/connect/{tampered_token}"),
        &[],
        &[],
    )
    .await;
    assert_eq!(tampered_get.status, 200);
    assert!(tampered_get.text().contains("not valid"), "got: {}", tampered_get.text());
    assert!(tampered_get.text().contains("exit 1"));

    // Build a validly signed but already-expired token
    let expired_at = (Utc::now().timestamp() - 60) as u64;
    let exp_body = format!(
        "{ssh_key_id}.{_user_a}.{}.d1",
        to_base36(expired_at)
    );
    let exp_sig = services.auth.connect_token_signature(&exp_body, &priv_key);
    let expired_token = format!("{exp_body}.{exp_sig}");
    let expired_get = send_http(
        &addr,
        "GET",
        &format!("/api/connect/{expired_token}"),
        &[],
        &[],
    )
    .await;
    assert_eq!(expired_get.status, 200);
    assert!(expired_get.text().contains("expired"), "got: {}", expired_get.text());
    assert!(expired_get.text().contains("exit 1"));

    // 9. Cross-org isolation for server.one / server.checkConnection / server.remove
    let one_cross = trpc_query(
        &addr,
        "server.one",
        Some(json!({ "serverId": connected_server_id })),
        &cookie_b,
    )
    .await;
    assert!(
        matches!(one_cross.trpc_error_code().as_str(), "UNAUTHORIZED" | "FORBIDDEN"),
        "expected cross-org rejection on server.one, got {}",
        one_cross.text()
    );

    let chk_cross = trpc_query(
        &addr,
        "server.checkConnection",
        Some(json!({ "serverId": connected_server_id })),
        &cookie_b,
    )
    .await;
    assert!(
        matches!(chk_cross.trpc_error_code().as_str(), "UNAUTHORIZED" | "FORBIDDEN"),
        "expected cross-org rejection on server.checkConnection, got {}",
        chk_cross.text()
    );

    let rm_cross = trpc_mutation(
        &addr,
        "server.remove",
        json!({ "serverId": connected_server_id }),
        &cookie_b,
    )
    .await;
    assert!(
        matches!(rm_cross.trpc_error_code().as_str(), "UNAUTHORIZED" | "FORBIDDEN"),
        "expected cross-org rejection on server.remove, got {}",
        rm_cross.text()
    );

    // 10. Live SSH server check: server.create -> checkConnection -> validate -> security -> remove
    let (ssh_port, ssh_handle) = spawn_fake_ssh(&pub_key).await;
    let create_srv = trpc_mutation(
        &addr,
        "server.create",
        json!({
            "name": "live-ssh-vps",
            "ipAddress": "127.0.0.1",
            "port": ssh_port,
            "username": "root",
            "sshKeyId": ssh_key_id,
            "serverType": "deploy",
            "enableDockerCleanup": true
        }),
        &cookie_a,
    )
    .await;
    assert_eq!(create_srv.status, 200, "server.create failed: {}", create_srv.text());
    let live_server_data = create_srv.trpc_data();
    assert!(live_server_data.get("agentConfig").is_none(), "agentConfig must be redacted");
    let live_server_id = live_server_data["serverId"]
        .as_str()
        .expect("live serverId")
        .to_owned();

    let one_own = trpc_query(
        &addr,
        "server.one",
        Some(json!({ "serverId": live_server_id })),
        &cookie_a,
    )
    .await;
    assert_eq!(one_own.status, 200);
    let one_own_text = one_own.text();
    assert!(!one_own_text.contains("PRIVATE KEY"), "private key must never leak");
    assert!(!one_own_text.contains("agentConfig"), "agentConfig must never leak");

    let chk_live = trpc_query(
        &addr,
        "server.checkConnection",
        Some(json!({ "serverId": live_server_id })),
        &cookie_a,
    )
    .await;
    assert_eq!(chk_live.status, 200, "checkConnection failed: {}", chk_live.text());
    assert_eq!(chk_live.trpc_data(), json!(true));

    let val_live = trpc_query(
        &addr,
        "server.validate",
        Some(json!({ "serverId": live_server_id })),
        &cookie_a,
    )
    .await;
    assert_eq!(val_live.status, 200, "validate failed: {}", val_live.text());
    assert_eq!(val_live.trpc_data()["docker"]["enabled"], json!(true));
    assert_eq!(val_live.trpc_data()["isSwarmInstalled"], json!(true));

    let sec_live = trpc_query(
        &addr,
        "server.security",
        Some(json!({ "serverId": live_server_id })),
        &cookie_a,
    )
    .await;
    assert_eq!(sec_live.status, 200, "security failed: {}", sec_live.text());
    assert_eq!(sec_live.trpc_data()["ufw"]["active"], json!(true));

    let rm_live = trpc_mutation(
        &addr,
        "server.remove",
        json!({ "serverId": live_server_id }),
        &cookie_a,
    )
    .await;
    assert_eq!(rm_live.status, 200, "server.remove failed: {}", rm_live.text());

    // 11. Stale deployment startup recovery check
    let dep_id = format!("dep_{}", rand_id());
    let created_at = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "serverId")
        VALUES ($1, 'Stale Build', 'running', '/tmp/stale.log', $2, $3)
        "#,
    )
    .bind(&dep_id)
    .bind(&created_at)
    .bind(&connected_server_id)
    .execute(&pool)
    .await
    .expect("insert stale deployment");

    let cancelled = cancel_stale_deployments(&pool)
        .await
        .expect("cancel stale deployments");
    assert_eq!(cancelled, 1, "expected 1 stale deployment recovered");

    let row = sqlx::query(
        r#"SELECT "status"::text AS status, "errorMessage" FROM "deployment" WHERE "deploymentId" = $1"#,
    )
    .bind(&dep_id)
    .fetch_one(&pool)
    .await
    .expect("fetch recovered deployment");
    assert_eq!(row.get::<String, _>("status"), "cancelled");
    assert_eq!(row.get::<Option<String>, _>("errorMessage"), None);

    // 11b. server.generateConnectCommand forwards onboarding=true into token payload.
    let onb_cmd = trpc_mutation(
        &addr,
        "server.generateConnectCommand",
        json!({
            "name": "connect-onb-vps",
            "serverType": "deploy",
            "enableDockerCleanup": true,
            "onboarding": true
        }),
        &cookie_a,
    )
    .await;
    assert_eq!(onb_cmd.status, 200, "{}", onb_cmd.text());
    let onb_token = onb_cmd.trpc_data()["token"].as_str().expect("token").to_owned();
    let decoded_onb = dogploy_server::api::connect::decode_connect_token(&onb_token)
        .expect("decode connect token");
    assert!(
        decoded_onb.onboarding,
        "expected onboarding=true to be forwarded into ConnectTokenPayload"
    );

    // 11c. server.setupLog rejects logPath outside services.paths.logs_path().
    let bad_log_dep = format!("dep_badlog_{}", rand_id());
    let bad_log_time = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO "deployment" ("deploymentId", "title", "status", "logPath", "createdAt", "serverId")
        VALUES ($1, 'Setup Server', 'done', '/etc/passwd', $2, $3)
        "#,
    )
    .bind(&bad_log_dep)
    .bind(&bad_log_time)
    .bind(&connected_server_id)
    .execute(&pool)
    .await
    .expect("insert traversal Setup Server deployment");
    let bad_log_resp = trpc_query(
        &addr,
        "server.setupLog",
        Some(json!({ "serverId": connected_server_id })),
        &cookie_a,
    )
    .await;
    assert!(
        bad_log_resp.status == 400 || bad_log_resp.status == 403,
        "expected 400/403 for logPath outside logs_path, got {} {}",
        bad_log_resp.status,
        bad_log_resp.text()
    );

    // 12. Phase 3 agent procedure stays unregistered (501 NOT_IMPLEMENTED)
    let agent_resp = trpc_query(
        &addr,
        "server.getAgentMetrics",
        Some(json!({ "range": "1h" })),
        &cookie_a,
    )
    .await;
    assert_eq!(agent_resp.status, 501, "expected 501 for deferred agent procedure");

    // 13. Double-check org A still owns only connected_server_id
    let all_a = trpc_query(&addr, "server.all", None, &cookie_a).await;
    assert_eq!(all_a.status, 200);
    let arr = all_a.trpc_data();
    assert_eq!(arr.as_array().map(Vec::len), Some(1));
    assert_eq!(arr[0]["organizationId"], json!(org_a));

    ssh_handle.abort();
    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

fn to_base36(mut n: u64) -> String {
    if n == 0 {
        return "0".to_owned();
    }
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    while n > 0 {
        out.push(DIGITS[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}
