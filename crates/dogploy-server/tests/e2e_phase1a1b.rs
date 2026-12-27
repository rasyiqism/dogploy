use std::path::PathBuf;
use std::sync::{Arc, Mutex};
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

const TEST_SECRET: &str = "e2e-phase1a1b-test-secret-do-not-use-in-production-0123456789abc";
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
    let db_name = format!("dogploy_e2e_1a1b_{}_{}", std::process::id(), nanos);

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
        r#"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid()"#
    ))
    .execute(&admin_pool)
    .await
    .expect("terminate temp db backends");

    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("drop temp database");
    admin_pool.close().await;
}

fn make_temp_base_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dogploy_{label}_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(dir.join("traefik/dynamic")).expect("create temp traefik dirs");
    dir
}

async fn spawn_server(
    pool: PgPool,
    base_dir: PathBuf,
) -> (String, Arc<AppServices>, tokio::task::JoinHandle<()>) {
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
        BasePaths::new(base_dir),
        false,
    ));
    let trpc = Arc::new(build_trpc_router(Arc::clone(&services)));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let state = AppState::new(
        Arc::clone(&services),
        trpc,
        None,
        "127.0.0.1".to_owned(),
        addr.port(),
    );
    let app = build_app(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("127.0.0.1:{}", addr.port()), services, handle)
}

async fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
    }
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header sep");
    let head = String::from_utf8_lossy(&buf[..sep]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    RawResponse {
        status,
        body: buf[sep + 4..].to_vec(),
    }
}

async fn trpc_query(addr: &str, proc_name: &str, input: Option<Value>, cookie: &str) -> RawResponse {
    let path = match input {
        Some(v) => {
            let wrapped = json!({ "json": v }).to_string();
            let enc: String = wrapped
                .bytes()
                .flat_map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                        vec![b as char]
                    } else {
                        format!("%{b:02X}").chars().collect()
                    }
                })
                .collect();
            format!("/api/trpc/{proc_name}?input={enc}")
        }
        None => format!("/api/trpc/{proc_name}"),
    };
    http_request(addr, "GET", &path, &[("Cookie", cookie)], None).await
}

async fn trpc_mutation(
    addr: &str,
    proc_name: &str,
    input: Option<Value>,
    cookie: &str,
) -> RawResponse {
    let body = json!({ "json": input.unwrap_or(Value::Null) }).to_string();
    http_request(
        addr,
        "POST",
        &format!("/api/trpc/{proc_name}"),
        &[("Cookie", cookie)],
        Some(&body),
    )
    .await
}

async fn trpc_mutation_with_host(
    addr: &str,
    proc_name: &str,
    input: Option<Value>,
    cookie: &str,
    host: &str,
) -> RawResponse {
    let body = json!({ "json": input.unwrap_or(Value::Null) }).to_string();
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "POST /api/trpc/{proc_name} HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..sep]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    RawResponse {
        status,
        body: buf[sep + 4..].to_vec(),
    }
}

async fn seed_user_and_session(
    pool: &PgPool,
    user_id: &str,
    email: &str,
    org_id: &str,
    role: &str,
    sensitive_verified: bool,
) -> String {
    let pw_hash = hash_password(TEST_PASS).expect("hash");
    let now = Utc::now().naive_utc();
    let created = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO "user" (
               "id", "firstName", "lastName", "email", "email_verified",
               "createdAt", "created_at", "updated_at", "role", "two_factor_enabled"
           )
           VALUES ($1, 'Test', 'User', $2, true, $3, $4, $4, 'user', false)
           ON CONFLICT ("id") DO NOTHING"#,
    )
    .bind(user_id)
    .bind(email)
    .bind(&created)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed user");

    sqlx::query(
        r#"INSERT INTO "account" ("id", "account_id", "provider_id", "user_id", "password", "created_at", "updated_at")
           VALUES ($1, $2, 'credential', $3, $4, $5, $5)
           ON CONFLICT ("id") DO NOTHING"#,
    )
    .bind(format!("acc_{user_id}"))
    .bind(user_id)
    .bind(user_id)
    .bind(&pw_hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed account");

    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
           VALUES ($1, 'Test Org', $2, now(), $3)
           ON CONFLICT ("id") DO NOTHING"#,
    )
    .bind(org_id)
    .bind(format!("slug-{org_id}"))
    .bind(user_id)
    .execute(pool)
    .await
    .expect("seed org");

    sqlx::query(
        r#"INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at")
           VALUES ($1, $2, $3, $4, now())
           ON CONFLICT ("id") DO NOTHING"#,
    )
    .bind(format!("mem_{user_id}_{org_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed member");

    let token = format!("tok_{user_id}_{}", URL_SAFE_NO_PAD.encode(user_id.as_bytes()));
    let session_id = format!("ses_{user_id}");
    let expires = Utc::now() + Duration::hours(24);
    sqlx::query(
        r#"INSERT INTO "session" ("id", "token", "expires_at", "user_id", "active_organization_id", "created_at", "updated_at")
           VALUES ($1, $2, $3, $4, $5, now(), now())"#,
    )
    .bind(&session_id)
    .bind(&token)
    .bind(expires.naive_utc())
    .bind(user_id)
    .bind(org_id)
    .execute(pool)
    .await
    .expect("seed session");

    if sensitive_verified {
        sqlx::query(
            r#"UPDATE "session" SET "sensitive_verified_at" = now() WHERE "id" = $1"#,
        )
        .bind(&session_id)
        .execute(pool)
        .await
        .expect("mark sensitive verified");
    }

    let signed = sign_session_token(&token, TEST_SECRET);
    format!("{SESSION_COOKIE_NAME}={signed}")
}

#[derive(Clone)]
struct RecordingSshServer {
    authorized_key: russh::keys::PublicKey,
    commands: Arc<Mutex<Vec<String>>>,
    stdin_payloads: Arc<Mutex<Vec<(String, String)>>>,
    active_cmd: Option<String>,
    active_stdin: Vec<u8>,
}

impl russh::server::Server for RecordingSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl russh::server::Handler for RecordingSshServer {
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

        // Wait for EOF when the command reads from stdin (`cat > ...`)
        if cmd.contains("cat >") {
            self.active_cmd = Some(cmd);
            self.active_stdin.clear();
            return Ok(());
        }

        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: russh::ChannelId,
        data: &[u8],
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.active_stdin.extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        if let Some(cmd) = self.active_cmd.take() {
            let payload = String::from_utf8_lossy(&self.active_stdin).into_owned();
            self.stdin_payloads.lock().unwrap().push((cmd, payload));
            self.active_stdin.clear();
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

#[allow(clippy::type_complexity)]
async fn spawn_recording_ssh(
    authorized_key: russh::keys::PublicKey,
) -> (
    u16,
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Vec<(String, String)>>>,
    tokio::task::JoinHandle<()>,
) {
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
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let port = listener.local_addr().unwrap().port();
    let commands = Arc::new(Mutex::new(Vec::new()));
    let stdin_payloads = Arc::new(Mutex::new(Vec::new()));
    let mut handler = RecordingSshServer {
        authorized_key,
        commands: Arc::clone(&commands),
        stdin_payloads: Arc::clone(&stdin_payloads),
        active_cmd: None,
        active_stdin: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        let _ = handler.run_on_socket(config, &listener).await;
    });
    (port, commands, stdin_payloads, handle)
}

#[tokio::test]
async fn settings_batch2_exclusions_rbac_persistence_confinement_and_ssh() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping e2e_phase1a1b: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let base_dir = make_temp_base_dir("e2e_1a1b");
    let (addr, services, server_handle) = spawn_server(pool.clone(), base_dir.clone()).await;

    let owner_cookie =
        seed_user_and_session(&pool, "usr_owner", "owner@example.com", "org_1", "owner", true)
            .await;
    let member_cookie =
        seed_user_and_session(&pool, "usr_member", "member@example.com", "org_1", "member", true)
            .await;

    // Ensure a single webServerSettings row exists.
    sqlx::query(r#"DELETE FROM "webServerSettings""#)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        r#"INSERT INTO "webServerSettings" ("id", "serverIp", "instanceOwnerId", "host", "created_at", "updated_at")
           VALUES ('wss_e2e_1', '198.51.100.10', 'usr_owner', 'panel.example.com', now(), now())"#,
    )
    .execute(&pool)
    .await
    .unwrap();

    // 1. Strictly excluded & deferred procedures MUST return 501 NOT_IMPLEMENTED
    for (proc_name, is_query) in [
        ("settings.updateEnforceSSO", false),
        ("settings.updateRemoteServersOnly", false),
        ("settings.pullUpdateImage", false),
        ("settings.getOpenApiDocument", true),
    ] {
        let resp = if is_query {
            trpc_query(&addr, proc_name, None, &owner_cookie).await
        } else {
            trpc_mutation(&addr, proc_name, Some(json!({})), &owner_cookie).await
        };
        assert_eq!(
            resp.status, 501,
            "{proc_name} must return 501 NOT_IMPLEMENTED, got {} {}",
            resp.status, resp.text()
        );
        assert_eq!(resp.trpc_error_code(), "NOT_IMPLEMENTED");
    }

    // 2. RBAC: non-owner/admin member MUST be denied with FORBIDDEN
    for (proc_name, payload) in [
        ("settings.updateServerIp", json!({ "serverIp": "1.2.3.4" })),
        ("settings.updateBuildsConcurrency", json!({ "buildsConcurrency": 4 })),
        ("settings.updateDockerCleanup", json!({ "enableDockerCleanup": true })),
        ("settings.updateLogCleanup", json!({ "cronExpression": "0 0 * * *" })),
        ("settings.saveSSHPrivateKey", json!({ "sshPrivateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc" })),
        ("settings.toggleDashboard", json!({ "enableDashboard": false })),
        ("settings.toggleRequests", json!({ "enable": true })),
        ("settings.cleanAllDeploymentQueue", json!({})),
        ("settings.updateTraefikConfig", json!({ "traefikConfig": "entryPoints: {}" })),
        ("settings.updateWebServerTraefikConfig", json!({ "traefikConfig": "http: {}" })),
        ("settings.updateMiddlewareTraefikConfig", json!({ "traefikConfig": "http: {}" })),
        ("settings.updateS3EnvAuth", json!({ "enabled": true })),
        ("settings.updateTraefikFile", json!({ "path": "dynamic/ok.yml", "traefikConfig": "a: 1" })),
    ] {
        let resp = trpc_mutation(&addr, proc_name, Some(payload), &member_cookie).await;
        assert_eq!(
            resp.status, 403,
            "member must get 403 on {proc_name}, got {} {}",
            resp.status, resp.text()
        );
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN");
    }

    // 3. updateTraefikFile path confinement (traversal, percent-encoded, NUL, absolute outside, symlink escape)
    let outside_file = base_dir.join("outside_secret.txt");
    std::fs::write(&outside_file, "SECRET").unwrap();
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(
            &outside_file,
            base_dir.join("traefik/dynamic/escape_link.yml"),
        );
        // Self-referencing symlink loop for readDirectories safety check
        let _ = std::os::unix::fs::symlink(
            base_dir.join("traefik"),
            base_dir.join("traefik/self_loop"),
        );
    }

    for bad_path in [
        "../outside_secret.txt",
        "dynamic/../../outside_secret.txt",
        "%2e%2e/outside_secret.txt",
        "%2e./outside_secret.txt",
        ".%2e/outside_secret.txt",
        "dynamic/foo\0.yml",
        outside_file.to_str().unwrap(),
        "dynamic/escape_link.yml",
    ] {
        let resp = trpc_mutation(
            &addr,
            "settings.updateTraefikFile",
            Some(json!({ "path": bad_path, "traefikConfig": "pwned: true" })),
            &owner_cookie,
        )
        .await;
        assert_eq!(
            resp.status, 400,
            "updateTraefikFile must reject {bad_path:?}, got {} {}",
            resp.status, resp.text()
        );
        assert_eq!(
            std::fs::read_to_string(&outside_file).unwrap(),
            "SECRET",
            "outside file must remain untouched"
        );
    }

    // Valid relative write inside BASE_PATH succeeds
    let resp = trpc_mutation(
        &addr,
        "settings.updateTraefikFile",
        Some(json!({ "path": "dynamic/safe.yml", "traefikConfig": "http:\n  routers: {}\n" })),
        &owner_cookie,
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        std::fs::read_to_string(base_dir.join("traefik/dynamic/safe.yml")).unwrap(),
        "http:\n  routers: {}\n"
    );

    // readDirectories skips symlinks (no infinite recursion)
    let dirs_resp = trpc_query(&addr, "settings.readDirectories", Some(json!({})), &owner_cookie).await;
    assert_eq!(dirs_resp.status, 200, "{}", dirs_resp.text());
    let dirs_str = dirs_resp.trpc_data().to_string();
    assert!(!dirs_str.contains("self_loop"), "symlinks must be skipped");
    assert!(!dirs_str.contains("escape_link.yml"), "symlinks must be skipped");

    // 4. Local Traefik config file mutations + toggleRequests
    assert_eq!(
        trpc_mutation(
            &addr,
            "settings.updateTraefikConfig",
            Some(json!({ "traefikConfig": "entryPoints:\n  web:\n    address: ':80'\n" })),
            &owner_cookie,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "settings.updateWebServerTraefikConfig",
            Some(json!({ "traefikConfig": "http: {}" })),
            &owner_cookie,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "settings.updateMiddlewareTraefikConfig",
            Some(json!({ "traefikConfig": "http:\n  middlewares: {}\n" })),
            &owner_cookie,
        )
        .await
        .status,
        200
    );
    let tr_on = trpc_mutation(
        &addr,
        "settings.toggleRequests",
        Some(json!({ "enable": true })),
        &owner_cookie,
    )
    .await;
    assert_eq!(tr_on.status, 200, "{}", tr_on.text());
    let main_yml = std::fs::read_to_string(base_dir.join("traefik/traefik.yml")).unwrap();
    assert!(main_yml.contains("accessLog:"));
    assert!(main_yml.contains("/etc/dokploy/traefik/dynamic/access.log"));

    let tr_off = trpc_mutation(
        &addr,
        "settings.toggleRequests",
        Some(json!({ "enable": false })),
        &owner_cookie,
    )
    .await;
    assert_eq!(tr_off.status, 200, "{}", tr_off.text());
    let main_yml_off = std::fs::read_to_string(base_dir.join("traefik/traefik.yml")).unwrap();
    assert!(!main_yml_off.contains("accessLog:"));

    // 5. Postgres persistence mutations
    let ip_resp = trpc_mutation(
        &addr,
        "settings.updateServerIp",
        Some(json!({ "serverIp": "203.0.113.55" })),
        &owner_cookie,
    )
    .await;
    assert_eq!(ip_resp.status, 200, "{}", ip_resp.text());
    assert_eq!(ip_resp.trpc_data()["serverIp"], "203.0.113.55");
    assert!(ip_resp.trpc_data().get("sshPrivateKey").is_none());

    assert_eq!(
        trpc_mutation(
            &addr,
            "settings.updateBuildsConcurrency",
            Some(json!({ "buildsConcurrency": 7 })),
            &owner_cookie,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "settings.updateDockerCleanup",
            Some(json!({ "enableDockerCleanup": true })),
            &owner_cookie,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        trpc_mutation(
            &addr,
            "settings.updateLogCleanup",
            Some(json!({ "cronExpression": "0 3 * * *" })),
            &owner_cookie,
        )
        .await
        .status,
        200
    );

    // saveSSHPrivateKey encrypts with enc:v1: and never leaks raw value
    let raw_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER-SECRET-KEY-MATERIAL\n-----END OPENSSH PRIVATE KEY-----";
    let key_resp = trpc_mutation(
        &addr,
        "settings.saveSSHPrivateKey",
        Some(json!({ "sshPrivateKey": raw_key })),
        &owner_cookie,
    )
    .await;
    assert_eq!(key_resp.status, 200, "{}", key_resp.text());
    assert!(!key_resp.text().contains("SUPER-SECRET-KEY-MATERIAL"));

    let db_key: Option<String> =
        sqlx::query_scalar(r#"SELECT "sshPrivateKey" FROM "webServerSettings" WHERE "id" = 'wss_e2e_1'"#)
            .fetch_one(&pool)
            .await
            .unwrap();
    let db_key = db_key.expect("encrypted sshPrivateKey must be stored");
    assert!(
        db_key.starts_with("enc:v1:"),
        "sshPrivateKey must be encrypted with enc:v1:, got prefix {:?}",
        &db_key[..db_key.len().min(12)]
    );
    assert!(!db_key.contains("SUPER-SECRET-KEY-MATERIAL"));

    let ws_get = trpc_query(&addr, "settings.getWebServerSettings", None, &owner_cookie).await;
    assert_eq!(ws_get.status, 200);
    let ws = ws_get.trpc_data();
    assert_eq!(ws["buildsConcurrency"], 7);
    assert_eq!(ws["enableDockerCleanup"], true);
    assert_eq!(ws["logCleanupCron"], "0 3 * * *");
    assert!(ws.get("sshPrivateKey").is_none());

    // updateS3EnvAuth
    let s3_resp = trpc_mutation(
        &addr,
        "settings.updateS3EnvAuth",
        Some(json!({ "enabled": true })),
        &owner_cookie,
    )
    .await;
    assert_eq!(s3_resp.status, 200, "{}", s3_resp.text());
    let s3_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "s3EnvAuthOrganizationId" FROM "webServerSettings" WHERE "id" = 'wss_e2e_1'"#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s3_org.as_deref(), Some("org_1"));

    // assignDomainServer
    let dom_resp = trpc_mutation(
        &addr,
        "settings.assignDomainServer",
        Some(json!({
            "host": "panel.example.com",
            "letsEncryptEmail": "ops@example.com",
            "certificateType": "letsencrypt",
            "https": true
        })),
        &owner_cookie,
    )
    .await;
    assert_eq!(dom_resp.status, 200, "{}", dom_resp.text());
    assert_eq!(dom_resp.trpc_data()["host"], "panel.example.com");
    assert_eq!(dom_resp.trpc_data()["https"], true);
    assert_eq!(dom_resp.trpc_data()["certificateConflicts"], json!([]));

    // cleanAllDeploymentQueue
    let q_resp = trpc_mutation(&addr, "settings.cleanAllDeploymentQueue", None, &owner_cookie).await;
    assert_eq!(q_resp.status, 200, "{}", q_resp.text());

    // toggleDashboard returns honest 501 NOT_IMPLEMENTED after authz/checks
    let dash_resp = trpc_mutation(
        &addr,
        "settings.toggleDashboard",
        Some(json!({ "enableDashboard": false })),
        &owner_cookie,
    )
    .await;
    assert_eq!(dash_resp.status, 501, "{}", dash_resp.text());
    assert_eq!(dash_resp.trpc_error_code(), "NOT_IMPLEMENTED");

    // updateTraefikPorts returns honest 501 NOT_IMPLEMENTED after validation
    let ports_resp = trpc_mutation(
        &addr,
        "settings.updateTraefikPorts",
        Some(json!({ "additionalPorts": [] })),
        &owner_cookie,
    )
    .await;
    assert_eq!(ports_resp.status, 501, "{}", ports_resp.text());
    assert_eq!(ports_resp.trpc_error_code(), "NOT_IMPLEMENTED");

    // fixCertificateConflicts returns honest 501 NOT_IMPLEMENTED after validation
    let cert_resp = trpc_mutation(
        &addr,
        "settings.fixCertificateConflicts",
        Some(json!({ "hosts": ["app.example.com"] })),
        &owner_cookie,
    )
    .await;
    assert_eq!(cert_resp.status, 501, "{}", cert_resp.text());
    assert_eq!(cert_resp.trpc_error_code(), "NOT_IMPLEMENTED");

    // togglePanelPort refuses disabling when not accessed via panel host
    let pp_bad = trpc_mutation_with_host(
        &addr,
        "settings.togglePanelPort",
        Some(json!({ "enable": false })),
        &owner_cookie,
        "127.0.0.1:3000",
    )
    .await;
    assert_eq!(pp_bad.status, 412, "{}", pp_bad.text());

    // updateServer returns BAD_REQUEST when not running as a Docker service
    let upd_srv = trpc_mutation(&addr, "settings.updateServer", None, &owner_cookie).await;
    assert_eq!(upd_srv.status, 400, "{}", upd_srv.text());

    // 6. Remote SSH verification (shell_quote + exec_with_stdin)
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let client_key = russh::keys::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("generate client key");
    let client_pub = client_key.public_key().clone();
    let client_pem = client_key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("pem")
        .to_string();
    let (ssh_port, ssh_commands, ssh_stdin, ssh_handle) = spawn_recording_ssh(client_pub).await;

    let enc_client_key = services.cipher.encrypt(&client_pem).unwrap();

    sqlx::query(
        r#"INSERT INTO "ssh-key" ("sshKeyId", "privateKey", "publicKey", "name", "organizationId", "createdAt")
           VALUES ('sshk_e2e_1', $1, 'ssh-ed25519 AAAA', 'e2e key', 'org_1', now())"#,
    )
    .bind(&enc_client_key)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO "server" ("serverId", "name", "ipAddress", "port", "username", "appName", "sshKeyId", "organizationId", "createdAt")
           VALUES ('srv_e2e_1', 'e2e-remote', '127.0.0.1', $1, 'root', 'e2e-srv', 'sshk_e2e_1', 'org_1', now())"#,
    )
    .bind(i32::from(ssh_port))
    .execute(&pool)
    .await
    .unwrap();

    // Remote updateTraefikFile MUST send payload via stdin, NOT argv
    let secret_payload = "http:\n  routers:\n    r1:\n      rule: 'Host(`a.example.com`)'\n";
    let rem_write = trpc_mutation(
        &addr,
        "settings.updateTraefikFile",
        Some(json!({
            "serverId": "srv_e2e_1",
            "path": "dynamic/remote-test.yml",
            "traefikConfig": secret_payload,
        })),
        &owner_cookie,
    )
    .await;
    assert_eq!(rem_write.status, 200, "{}", rem_write.text());

    // Remote writeTraefikEnv MUST send env via stdin, NOT argv
    let env_payload = "CF_API_TOKEN=super-secret-token-value\n";
    let rem_env = trpc_mutation(
        &addr,
        "settings.writeTraefikEnv",
        Some(json!({
            "serverId": "srv_e2e_1",
            "env": env_payload,
        })),
        &owner_cookie,
    )
    .await;
    assert_eq!(rem_env.status, 200, "{}", rem_env.text());

    // Remote cleanups & reloadTraefik
    for proc_name in [
        "settings.cleanUnusedImages",
        "settings.cleanStoppedContainers",
        "settings.cleanDockerBuilder",
        "settings.cleanUnusedVolumes",
        "settings.cleanDockerPrune",
        "settings.cleanAll",
        "settings.reloadTraefik",
        "settings.setupGPU",
    ] {
        let r = trpc_mutation(
            &addr,
            proc_name,
            Some(json!({ "serverId": "srv_e2e_1" })),
            &owner_cookie,
        )
        .await;
        assert_eq!(r.status, 200, "{proc_name} failed: {} {}", r.status, r.text());
    }

    // Remote updateDockerCleanup updates server row
    let rem_dc = trpc_mutation(
        &addr,
        "settings.updateDockerCleanup",
        Some(json!({ "serverId": "srv_e2e_1", "enableDockerCleanup": true })),
        &owner_cookie,
    )
    .await;
    assert_eq!(rem_dc.status, 200, "{}", rem_dc.text());
    let srv_dc: bool =
        sqlx::query_scalar(r#"SELECT "enableDockerCleanup" FROM "server" WHERE "serverId" = 'srv_e2e_1'"#)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(srv_dc);

    // Verify stdin payloads and absence of secrets in argv
    let recorded_cmds = ssh_commands.lock().unwrap().clone();
    let recorded_stdin = ssh_stdin.lock().unwrap().clone();
    assert!(
        recorded_cmds.iter().all(|c| !c.contains("super-secret-token-value")),
        "secret env must NOT appear in SSH command argv: {recorded_cmds:?}"
    );
    assert!(
        recorded_cmds.iter().all(|c| !c.contains("a.example.com")),
        "traefik config payload must NOT appear in SSH command argv: {recorded_cmds:?}"
    );
    assert!(
        recorded_stdin.iter().any(|(_, p)| p == secret_payload),
        "expected remote traefik file payload in SSH stdin: {recorded_stdin:?}"
    );
    assert!(
        recorded_stdin.iter().any(|(_, p)| p == env_payload),
        "expected traefik env payload in SSH stdin: {recorded_stdin:?}"
    );
    assert!(
        recorded_cmds
            .iter()
            .any(|c| c.contains("'/etc/dokploy/traefik/dynamic/remote-test.yml'")),
        "expected shell-quoted remote path in SSH command: {recorded_cmds:?}"
    );

    ssh_handle.abort();
    server_handle.abort();
    let _ = std::fs::remove_dir_all(&base_dir);
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
