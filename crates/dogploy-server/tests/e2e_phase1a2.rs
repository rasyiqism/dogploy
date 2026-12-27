//! End-to-end integration tests for Phase 1a-2 Task 8: 5 authorized WebSocket endpoints.
//!
//! Tests:
//! - Unauthenticated upgrades to all 5 WS routes return HTTP 401 before SSH/Docker runs.
//! - Cross-org / missing-permission upgrades return HTTP 403 before SSH/Docker runs.
//! - Cross-site `Origin` mismatch on cookie-authenticated upgrade returns HTTP 403.
//! - Path traversal / symlink escape `logPath` values are rejected with HTTP 400.
//! - Authenticated `/listen-deployment` streams live log content from a confined temp `BASE_PATH`.
//! - Authenticated `/terminal` bridges interactive stdin/stdout and resize to an in-process
//!   `russh::server` PTY via `dogploy_runtime::SshPtyHandle::split()`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::header::{COOKIE, HOST, ORIGIN};
use axum::http::Request;
use chrono::{Duration as ChronoDuration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{FieldCipher, ResolvedSecrets};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{generate_ed25519_keypair, BasePaths, SshPool, SshPoolConfig};
use dogploy_server::{build_app, build_trpc_router, AppServices, AppState};
use futures_util::{SinkExt, StreamExt};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use sqlx::Row;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const TEST_SECRET: &str = "phase1a2-ws-test-secret-0123456789abcdef0123456789abcdef";

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    format!("{pid}_{nanos}")
}

fn migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("migrations-upstream")
}

async fn setup_temp_db(admin_url: &str) -> (String, PgPool) {
    let db_name = format!("dogploy_ws_{}", unique_suffix());
    let admin = connect_pool(&DbConfig {
        database_url: admin_url.to_owned(),
        min_connections: 1,
        max_connections: 2,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect admin db");

    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin)
        .await
        .expect("create temp db");
    admin.close().await;

    let temp_url = if let Some((prefix, _)) = admin_url.rsplit_once('/') {
        format!("{prefix}/{db_name}")
    } else {
        panic!("invalid TEST_DATABASE_URL");
    };

    let pool = connect_pool(&DbConfig {
        database_url: temp_url,
        min_connections: 1,
        max_connections: 5,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect temp db");

    let migrations = load_journal_migrations(&migrations_dir()).expect("load migrations");
    apply_migrations(&pool, &migrations, false)
        .await
        .expect("apply migrations");

    (db_name, pool)
}

async fn teardown_temp_db(admin_url: &str, db_name: &str, pool: PgPool) {
    pool.close().await;
    let admin = connect_pool(&DbConfig {
        database_url: admin_url.to_owned(),
        min_connections: 1,
        max_connections: 2,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect admin db for drop");

    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(db_name)
    .execute(&admin)
    .await
    .ok();

    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin)
        .await
        .ok();
    admin.close().await;
}

struct TempBasePath(PathBuf);

impl TempBasePath {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("dogploy-ws-test-{}", unique_suffix()));
        std::fs::create_dir_all(dir.join("logs")).expect("create temp logs dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempBasePath {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn spawn_server(
    pool: PgPool,
    base_path: PathBuf,
) -> (SocketAddr, FieldCipher, tokio::task::JoinHandle<()>) {
    let secrets = ResolvedSecrets {
        better_auth_secret: TEST_SECRET.to_owned(),
        encryption_secret: None,
        allow_legacy_decrypt: false,
    };
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let test_cipher = FieldCipher::new(&secrets, None).expect("test cipher");
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth state"));
    let ssh = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(30),
        max_sessions: 8,
    });
    let queue = DeploymentQueue::new(
        Arc::new(|_| 1),
        Arc::new(|_| Box::pin(async { Err("unused".to_owned()) })),
    );
    let services = Arc::new(AppServices::new(
        pool,
        cipher,
        ssh,
        None,
        queue,
        auth,
        BasePaths::new(base_path),
        false,
    ));
    let trpc = Arc::new(build_trpc_router(Arc::clone(&services)));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(services, trpc, None, "127.0.0.1".to_owned(), addr.port());
    let app = build_app(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, test_cipher, handle)
}

async fn seed_org_and_user(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    email: &str,
    role: &str,
) -> String {
    let pw_hash = hash_password("StrongPass!123").expect("hash password");
    let now = Utc::now().naive_utc();
    let expires = (Utc::now() + ChronoDuration::hours(24)).naive_utc();

    let created_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "email", "email_verified",
            "createdAt", "created_at", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, 'Test', 'User', $2, true, $3, $4, $4, 'user', false)
        ON CONFLICT ("id") DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(email)
    .bind(&created_str)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "owner_id", "created_at")
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(org_id)
    .bind(format!("Org {org_id}"))
    .bind(format!("org-{org_id}"))
    .bind(user_id)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert org");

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

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at")
        VALUES ($1, $2, $3, $4, $5)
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

    let raw_token = format!("tok-{user_id}-{}", unique_suffix());
    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
        VALUES ($1, $2, $3, $4, $4, $5, $6)
        "#,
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

async fn seed_app_and_deployment(
    pool: &PgPool,
    org_id: &str,
    project_id: &str,
    env_id: &str,
    app_id: &str,
    deployment_id: &str,
    log_path: &str,
) {
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "organizationId", "createdAt") VALUES ($1, $2, $3, $4)"#,
    )
    .bind(project_id)
    .bind(format!("Proj {project_id}"))
    .bind(org_id)
    .bind(now.to_string())
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt") VALUES ($1, 'production', $2, $3)"#,
    )
    .bind(env_id)
    .bind(project_id)
    .bind(now.to_string())
    .execute(pool)
    .await
    .expect("insert env");

    sqlx::query(
        r#"
        INSERT INTO "application" ("applicationId", "name", "appName", "environmentId", "createdAt")
        VALUES ($1, 'ws-app', $2, $3, $4)
        "#,
    )
    .bind(app_id)
    .bind(format!("ws-app-{app_id}"))
    .bind(env_id)
    .bind(now.to_string())
    .execute(pool)
    .await
    .expect("insert application");

    sqlx::query(
        r#"
        INSERT INTO "deployment" ("deploymentId", "title", "logPath", "applicationId", "createdAt")
        VALUES ($1, 'WS Test Deploy', $2, $3, $4)
        "#,
    )
    .bind(deployment_id)
    .bind(log_path)
    .bind(app_id)
    .bind(now.to_string())
    .execute(pool)
    .await
    .expect("insert deployment");
}

async fn seed_ssh_server(
    pool: &PgPool,
    cipher: &FieldCipher,
    org_id: &str,
    server_id: &str,
    ssh_key_id: &str,
    port: u16,
    private_key_pem: &str,
) {
    let now = Utc::now().naive_utc();
    let enc_key = cipher.encrypt(private_key_pem).expect("encrypt key");
    sqlx::query(
        r#"
        INSERT INTO "ssh-key" ("sshKeyId", "name", "privateKey", "publicKey", "organizationId", "createdAt")
        VALUES ($1, 'ws-key', $2, 'ssh-ed25519 AAAA', $3, $4)
        "#,
    )
    .bind(ssh_key_id)
    .bind(enc_key)
    .bind(org_id)
    .bind(now.to_string())
    .execute(pool)
    .await
    .expect("insert ssh key");

    sqlx::query(
        r#"
        INSERT INTO "server" ("serverId", "name", "appName", "ipAddress", "port", "username", "sshKeyId", "organizationId", "createdAt")
        VALUES ($1, 'ws-vps', $2, '127.0.0.1', $3, 'root', $4, $5, $6)
        "#,
    )
    .bind(server_id)
    .bind(format!("srv-{server_id}"))
    .bind(i32::from(port))
    .bind(ssh_key_id)
    .bind(org_id)
    .bind(now.to_string())
    .execute(pool)
    .await
    .expect("insert server");
}

#[derive(Clone)]
struct PtyEchoSshServer {
    authorized_key: russh::keys::PublicKey,
    pty_requested: Arc<AtomicBool>,
    shell_requested: Arc<AtomicBool>,
    resized: Arc<AtomicBool>,
    commands: Arc<std::sync::Mutex<Vec<String>>>,
}

impl server::Server for PtyEchoSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for PtyEchoSshServer {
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_requested.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_requested.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        session.data(channel, b"PTY_READY\r\n".to_vec())?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.resized.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.commands.lock().unwrap().push(cmd.clone());
        session.channel_success(channel)?;

        if cmd.contains("docker inspect") {
            let reply = if cmd.contains("own-cid") {
                "/own|ws-app-app-remote||"
            } else {
                "/foreign|other-tenant-app||"
            };
            session.data(channel, reply.as_bytes().to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        if cmd.contains("docker") && cmd.contains("logs") {
            session.data(channel, b"OWN_LOG_LINE\n".to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut echoed = b"ECHO:".to_vec();
        echoed.extend_from_slice(data);
        session.data(channel, echoed)?;
        Ok(())
    }
}

#[allow(clippy::type_complexity)]
async fn spawn_pty_ssh_server(
    authorized_key: russh::keys::PublicKey,
) -> (
    u16,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let host_key = russh::keys::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("generate host key");
    let mut config = server::Config::default();
    config.keys = vec![host_key];
    config.methods = russh::MethodSet::from([russh::MethodKind::PublicKey].as_slice());
    config.auth_rejection_time = Duration::from_millis(10);
    config.inactivity_timeout = Some(Duration::from_secs(30));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let port = listener.local_addr().unwrap().port();
    let pty_requested = Arc::new(AtomicBool::new(false));
    let shell_requested = Arc::new(AtomicBool::new(false));
    let resized = Arc::new(AtomicBool::new(false));
    let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut handler = PtyEchoSshServer {
        authorized_key,
        pty_requested: Arc::clone(&pty_requested),
        shell_requested: Arc::clone(&shell_requested),
        resized: Arc::clone(&resized),
        commands: Arc::clone(&commands),
    };
    let handle = tokio::spawn(async move {
        let _ = handler.run_on_socket(config, &listener).await;
    });
    (port, pty_requested, shell_requested, resized, commands, handle)
}

async fn ws_connect_status(
    url: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    u16,
> {
    let mut req: Request<()> = url.into_client_request().expect("ws request");
    if let Some(c) = cookie {
        req.headers_mut()
            .insert(COOKIE, c.parse().expect("cookie header"));
    }
    if let Some(o) = origin {
        req.headers_mut()
            .insert(ORIGIN, o.parse().expect("origin header"));
    }
    let _ = HOST;
    match tokio_tungstenite::connect_async(req).await {
        Ok((stream, _)) => Ok(stream),
        Err(WsError::Http(resp)) => Err(resp.status().as_u16()),
        Err(other) => panic!("unexpected ws error for {url}: {other}"),
    }
}

#[tokio::test]
async fn websocket_auth_confinement_logs_and_pty_terminal() {
    let admin_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => {
            eprintln!("skipping e2e_phase1a2: TEST_DATABASE_URL not set");
            return;
        }
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let base = TempBasePath::new();
    let (addr, cipher, server_handle) = spawn_server(pool.clone(), base.path().to_path_buf()).await;

    // Create a confined log file under temp BASE_PATH/logs
    let log_file = base.path().join("logs").join("deploy-ws-1.log");
    std::fs::write(&log_file, "line-1: build started\nline-2: build ok\n").expect("write log");
    let log_path_str = log_file.to_string_lossy().into_owned();

    // Create a symlink inside logs/ pointing outside logs/
    #[cfg(unix)]
    {
        let outside = base.path().join("secret-outside.log");
        std::fs::write(&outside, "TOP_SECRET").expect("write outside");
        let _ = std::os::unix::fs::symlink(&outside, base.path().join("logs").join("escape.log"));
    }

    // Seed Org A (owner + restricted member) and Org B (owner)
    let owner_a_cookie = seed_org_and_user(&pool, "org-a", "user-a-owner", "owner-a@test.local", "owner").await;
    let member_a_cookie = seed_org_and_user(&pool, "org-a", "user-a-mem", "mem-a@test.local", "member").await;
    let owner_b_cookie = seed_org_and_user(&pool, "org-b", "user-b-owner", "owner-b@test.local", "owner").await;

    seed_app_and_deployment(
        &pool,
        "org-a",
        "proj-a",
        "env-a",
        "app-a",
        "dep-a",
        &log_path_str,
    )
    .await;

    // Verify DB row exists
    let cnt: i64 = sqlx::query(r#"SELECT COUNT(*) AS c FROM "deployment""#)
        .fetch_one(&pool)
        .await
        .expect("count deployments")
        .get("c");
    assert_eq!(cnt, 1);

    // Spawn in-process PTY SSH server and seed server row for Org A
    let (priv_pem, pub_openssh) = generate_ed25519_keypair("ws-test").expect("gen ed25519");
    let auth_pub = russh::keys::parse_public_key_base64(
        pub_openssh.split_whitespace().nth(1).expect("pub b64"),
    )
    .expect("parse pubkey");
    let (ssh_port, pty_req, shell_req, resized, ssh_commands, ssh_handle) =
        spawn_pty_ssh_server(auth_pub).await;
    seed_ssh_server(&pool, &cipher, "org-a", "srv-a", "key-a", ssh_port, &priv_pem).await;

    let base_ws = format!("ws://{addr}");
    let encoded_log = urlencoding::encode(&log_path_str);

    // 1. Unauthenticated upgrades to ALL 5 routes MUST return HTTP 401 before SSH/Docker runs
    for path in [
        format!("/listen-deployment?logPath={encoded_log}"),
        "/drawer-logs".to_owned(),
        "/docker-container-logs?containerId=abc123".to_owned(),
        "/docker-container-terminal?containerId=abc123".to_owned(),
        "/terminal?serverId=srv-a".to_owned(),
    ] {
        let status = ws_connect_status(&format!("{base_ws}{path}"), None, None)
            .await
            .expect_err(&format!("expected 401 for unauthenticated {path}"));
        assert_eq!(status, 401, "expected 401 for {path}, got {status}");
    }
    assert!(!pty_req.load(Ordering::SeqCst), "SSH PTY must not open on 401");

    // 2. Cross-org upgrades (Org B -> Org A resources) MUST return HTTP 403
    for path in [
        format!("/listen-deployment?logPath={encoded_log}"),
        "/docker-container-logs?containerId=abc123&serverId=srv-a".to_owned(),
        "/docker-container-terminal?containerId=abc123&serverId=srv-a".to_owned(),
        "/terminal?serverId=srv-a".to_owned(),
    ] {
        let status = ws_connect_status(&format!("{base_ws}{path}"), Some(&owner_b_cookie), None)
            .await
            .expect_err(&format!("expected 403 for cross-org {path}"));
        assert_eq!(status, 403, "expected 403 for cross-org {path}, got {status}");
    }

    // 3. Missing-permission member upgrades MUST return HTTP 403
    for path in [
        format!("/listen-deployment?logPath={encoded_log}"),
        "/docker-container-logs?containerId=abc123".to_owned(),
        "/docker-container-terminal?containerId=abc123".to_owned(),
        "/terminal?serverId=srv-a".to_owned(),
        "/terminal?serverId=local&port=22&username=root".to_owned(),
    ] {
        let status = ws_connect_status(&format!("{base_ws}{path}"), Some(&member_a_cookie), None)
            .await
            .expect_err(&format!("expected 403 for restricted member {path}"));
        assert_eq!(status, 403, "expected 403 for restricted member {path}, got {status}");
    }
    assert!(!pty_req.load(Ordering::SeqCst), "SSH PTY must not open on 403");

    // 4. Cross-site Origin header mismatch on cookie-auth upgrade MUST return HTTP 403
    let origin_status = ws_connect_status(
        &format!("{base_ws}/drawer-logs"),
        Some(&owner_a_cookie),
        Some("https://evil.attacker.example"),
    )
    .await
    .expect_err("expected 403 for cross-site Origin");
    assert_eq!(origin_status, 403);

    // 5. Traversal logPath values MUST be rejected with HTTP 400
    for bad in [
        "../../etc/passwd",
        "%2e%2e/etc/passwd",
        "%2e./etc/passwd",
        ".%2e/etc/passwd",
    ] {
        let status = ws_connect_status(
            &format!("{base_ws}/listen-deployment?logPath={bad}"),
            Some(&owner_a_cookie),
            None,
        )
        .await
        .expect_err(&format!("expected 400 for traversal logPath {bad}"));
        assert_eq!(status, 400, "expected 400 for traversal {bad}, got {status}");
    }

    #[cfg(unix)]
    {
        let escape_path = base.path().join("logs").join("escape.log");
        let escape_lossy = escape_path.to_string_lossy();
        let escape_str = urlencoding::encode(&escape_lossy);
        let status = ws_connect_status(
            &format!("{base_ws}/listen-deployment?logPath={escape_str}"),
            Some(&owner_a_cookie),
            None,
        )
        .await
        .expect_err("expected 400 for symlink escape");
        assert_eq!(status, 400, "expected 400 for symlink escape, got {status}");
    }

    // 6. Authenticated /listen-deployment streams live log content from confined file
    let mut log_ws = ws_connect_status(
        &format!("{base_ws}/listen-deployment?logPath={encoded_log}"),
        Some(&owner_a_cookie),
        Some(&format!("http://{addr}")),
    )
    .await
    .expect("authenticated listen-deployment upgrade should succeed");

    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !collected.contains("line-2: build ok") && tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(Message::Text(text)))) =
            tokio::time::timeout(Duration::from_secs(2), log_ws.next()).await
        {
            collected.push_str(&text);
        }
    }
    assert!(
        collected.contains("line-1: build started") && collected.contains("line-2: build ok"),
        "expected streamed log lines, got: {collected:?}"
    );
    let _ = log_ws.close(None).await;

    // 7. Authenticated /terminal bridges interactive stdin/stdout and resize to russh PTY
    let mut term_ws = ws_connect_status(
        &format!("{base_ws}/terminal?serverId=srv-a&cols=100&rows=40"),
        Some(&owner_a_cookie),
        Some(&format!("http://{addr}")),
    )
    .await
    .expect("authenticated terminal upgrade should succeed");

    let mut term_out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !term_out.contains("PTY_READY") && tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(Message::Text(text)))) =
            tokio::time::timeout(Duration::from_secs(2), term_ws.next()).await
        {
            term_out.push_str(&text);
        }
    }
    assert!(
        term_out.contains("PTY_READY"),
        "expected PTY_READY banner, got: {term_out:?}"
    );

    // Send resize JSON message and interactive input
    term_ws
        .send(Message::Text(
            r#"{"type":"resize","cols":120,"rows":50}"#.into(),
        ))
        .await
        .expect("send resize");
    term_ws
        .send(Message::Text("hello-pty\n".into()))
        .await
        .expect("send stdin");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !term_out.contains("ECHO:hello-pty") && tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(Message::Text(text)))) =
            tokio::time::timeout(Duration::from_secs(2), term_ws.next()).await
        {
            term_out.push_str(&text);
        }
    }
    assert!(
        term_out.contains("ECHO:hello-pty"),
        "expected echoed PTY data, got: {term_out:?}"
    );
    assert!(pty_req.load(Ordering::SeqCst), "PTY should have been requested");
    assert!(shell_req.load(Ordering::SeqCst), "shell should have been requested");
    assert!(resized.load(Ordering::SeqCst), "resize should have been forwarded");

    let _ = term_ws.close(None).await;

    // 8. Authenticated /drawer-logs upgrades cleanly
    let mut drawer_ws = ws_connect_status(
        &format!("{base_ws}/drawer-logs"),
        Some(&owner_a_cookie),
        None,
    )
    .await
    .expect("authenticated drawer-logs upgrade should succeed");
    let _ = drawer_ws.close(None).await;

    // 9. Leading '-' in `since` MUST be rejected with HTTP 400
    let since_status = ws_connect_status(
        &format!("{base_ws}/docker-container-logs?containerId=own-cid&since=-10m"),
        Some(&owner_a_cookie),
        None,
    )
    .await
    .expect_err("expected 400 for negative since");
    assert_eq!(since_status, 400);

    // 10. Container-to-service ownership verification for restricted member
    sqlx::query(
        r#"
        INSERT INTO "application" ("applicationId", "name", "appName", "environmentId", "serverId", "createdAt")
        VALUES ('app-remote', 'ws-remote-app', 'ws-app-app-remote', 'env-a', 'srv-a', $1)
        "#,
    )
    .bind(Utc::now().naive_utc().to_string())
    .execute(&pool)
    .await
    .expect("insert remote app");

    sqlx::query(
        r#"
        UPDATE "member"
        SET "accesedProjects" = ARRAY['proj-a'],
            "accessedEnvironments" = ARRAY['env-a'],
            "accesedServices" = ARRAY['app-remote'],
            "accessedServers" = ARRAY['srv-a']
        WHERE "user_id" = 'user-a-mem' AND "organization_id" = 'org-a'
        "#,
    )
    .execute(&pool)
    .await
    .expect("grant member access to app-remote");

    ssh_commands.lock().unwrap().clear();

    // Member passes allowed serviceId='app-remote' with container belonging to 'other-tenant-app'
    let logs_mismatch = ws_connect_status(
        &format!("{base_ws}/docker-container-logs?containerId=foreign-cid&serverId=srv-a&serviceId=app-remote"),
        Some(&member_a_cookie),
        None,
    )
    .await
    .expect_err("expected 403 for mismatched container label on logs");
    assert_eq!(logs_mismatch, 403);

    let term_mismatch = ws_connect_status(
        &format!("{base_ws}/docker-container-terminal?containerId=foreign-cid&serverId=srv-a&serviceId=app-remote"),
        Some(&member_a_cookie),
        None,
    )
    .await
    .expect_err("expected 403 for mismatched container label on terminal");
    assert_eq!(term_mismatch, 403);

    {
        let cmds = ssh_commands.lock().unwrap();
        assert!(
            cmds.iter().any(|c| c.contains("docker inspect")),
            "expected docker inspect to run before rejecting"
        );
        assert!(
            !cmds
                .iter()
                .any(|c| c.contains("logs") || c.contains("exec")),
            "logs/exec must NEVER spawn on container ownership mismatch: {cmds:?}"
        );
    }

    // Matching container label allows restricted member to stream logs
    let mut own_logs_ws = ws_connect_status(
        &format!("{base_ws}/docker-container-logs?containerId=own-cid&serverId=srv-a&serviceId=app-remote"),
        Some(&member_a_cookie),
        None,
    )
    .await
    .expect("matching container label should upgrade");
    let mut own_log_out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !own_log_out.contains("OWN_LOG_LINE") && tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(Message::Text(text)))) =
            tokio::time::timeout(Duration::from_secs(2), own_logs_ws.next()).await
        {
            own_log_out.push_str(&text);
        }
    }
    assert!(
        own_log_out.contains("OWN_LOG_LINE"),
        "expected OWN_LOG_LINE, got: {own_log_out:?}"
    );
    let _ = own_logs_ws.close(None).await;

    ssh_handle.abort();
    server_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
