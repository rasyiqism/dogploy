use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use dogploy_crypto::{resolve_secrets, FieldCipher};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::{DeploymentJob, DeploymentQueue, DeploymentTarget};
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::deployer::{make_processor, resolve_log_file_path, DeployerDeps};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodSet};
use serde_json::json;
use sqlx::Row;
use tokio::net::TcpListener;

const TEST_SECRET: &str = "api-workloads-b-test-secret-do-not-use-in-prod-0123456789abcdef";
const SECRET_ENV_VALUE: &str = "SUPER_SECRET_ENV_VALUE_987654";
const SECRET_REG_PASS: &str = "SUPER_SECRET_REG_PASS_654321";
const SECRET_COMPOSE_ENV: &str = "COMPOSE_SECRET_XYZ_112233";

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
    let db_name = format!("dogploy_api_wl_b_{}_{}", std::process::id(), nanos);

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

#[derive(Clone, Default)]
struct SshBehavior {
    fail_on_service_cmd: bool,
    fail_stderr: String,
    service_exists: bool,
    service_ls_stdout: String,
    delay_on_service_ms: u64,
    events: Arc<Mutex<Vec<String>>>,
}

#[derive(Debug, Clone)]
struct RecordedStdin {
    command: String,
    stdin: String,
}

#[derive(Clone)]
struct RecordingDeploySsh {
    authorized_key: PublicKey,
    commands: Arc<Mutex<Vec<String>>>,
    stdins: Arc<Mutex<Vec<RecordedStdin>>>,
    current_cmd: Arc<Mutex<String>>,
    last_stdin: Arc<Mutex<Vec<u8>>>,
    behavior: Arc<Mutex<SshBehavior>>,
}

impl server::Server for RecordingDeploySsh {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for RecordingDeploySsh {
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
        let cmd = String::from_utf8_lossy(data).into_owned();
        let expects_stdin = cmd.contains("cat >")
            || cmd.contains("cat>")
            || cmd.contains("--password-stdin");
        self.commands.lock().unwrap().push(cmd.clone());
        *self.current_cmd.lock().unwrap() = cmd.clone();
        self.last_stdin.lock().unwrap().clear();
        session.channel_success(channel)?;
        if expects_stdin {
            return Ok(());
        }

        let behavior = self.behavior.lock().unwrap().clone();
        let is_service_cmd =
            cmd.contains("docker service create") || cmd.contains("docker service update");
        if is_service_cmd {
            behavior
                .events
                .lock()
                .unwrap()
                .push(format!("start:{cmd}"));
            if behavior.delay_on_service_ms > 0 {
                tokio::time::sleep(Duration::from_millis(behavior.delay_on_service_ms)).await;
            }
            behavior.events.lock().unwrap().push(format!("end:{cmd}"));
        }

        let (exit_code, stdout, stderr) = if cmd.contains("docker service inspect") {
            (
                if behavior.service_exists { 0 } else { 1 },
                String::new(),
                String::new(),
            )
        } else if cmd.contains("docker service ls") {
            (0, behavior.service_ls_stdout.clone(), String::new())
        } else if is_service_cmd && behavior.fail_on_service_cmd {
            (1, String::new(), behavior.fail_stderr.clone())
        } else {
            (0, String::new(), String::new())
        };

        if !stdout.is_empty() {
            session.data(channel, stdout.into_bytes())?;
        }
        if !stderr.is_empty() {
            session.extended_data(channel, 1, stderr.into_bytes())?;
        }
        session.exit_status_request(channel, exit_code)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.last_stdin.lock().unwrap().extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = self.current_cmd.lock().unwrap().clone();
        let buf = self.last_stdin.lock().unwrap().clone();
        if !buf.is_empty() {
            self.stdins.lock().unwrap().push(RecordedStdin {
                command: cmd,
                stdin: String::from_utf8_lossy(&buf).into_owned(),
            });
        }
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

struct MockSshHandle {
    port: u16,
    client_pem: String,
    commands: Arc<Mutex<Vec<String>>>,
    stdins: Arc<Mutex<Vec<RecordedStdin>>>,
    behavior: Arc<Mutex<SshBehavior>>,
}

async fn start_recording_ssh_server() -> MockSshHandle {
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let client_key =
        PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("client key");
    let client_pem = client_key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("pem")
        .to_string();
    let authorized_key = client_key.public_key().clone();
    let host_key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("host key");

    let commands = Arc::new(Mutex::new(Vec::new()));
    let stdins = Arc::new(Mutex::new(Vec::new()));
    let behavior = Arc::new(Mutex::new(SshBehavior::default()));
    let handler = RecordingDeploySsh {
        authorized_key,
        commands: Arc::clone(&commands),
        stdins: Arc::clone(&stdins),
        current_cmd: Arc::new(Mutex::new(String::new())),
        last_stdin: Arc::new(Mutex::new(Vec::new())),
        behavior: Arc::clone(&behavior),
    };

    let mut cfg = server::Config::default();
    cfg.keys.push(host_key);
    cfg.methods = MethodSet::from([russh::MethodKind::PublicKey].as_slice());
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let port = listener.local_addr().expect("ssh addr").port();
    tokio::spawn(async move {
        let mut srv = handler;
        let _ = srv.run_on_socket(cfg, &listener).await;
    });

    MockSshHandle {
        port,
        client_pem,
        commands,
        stdins,
        behavior,
    }
}

struct SeedFixture {
    org_id: String,
    project_id: String,
    env_id: String,
    ssh_key_id: String,
    server_id: String,
    registry_id: String,
}

async fn seed_base_fixture(
    pool: &PgPool,
    cipher: &FieldCipher,
    ssh_port: u16,
    ssh_private_key_pem: &str,
) -> SeedFixture {
    let org_id = format!("org-{}", std::process::id());
    let user_id = format!("user-{}", std::process::id());
    let project_id = "proj-b".to_owned();
    let env_id = "env-b".to_owned();
    let ssh_key_id = "sshkey-b".to_owned();
    let server_id = "srv-b".to_owned();
    let registry_id = "reg-b".to_owned();
    let now = Utc::now().to_rfc3339();

    let now_naive = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "createdAt", "created_at",
            "email", "email_verified", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, 'Deploy', 'Owner', $2, $3, 'owner-b@example.com', true, $3, 'user', false)
        "#,
    )
    .bind(&user_id)
    .bind(&now)
    .bind(now_naive)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id") VALUES ($1, 'Deploy Org', $2, $3, $4)"#,
    )
    .bind(&org_id)
    .bind(format!("slug-{org_id}"))
    .bind(now_naive)
    .bind(&user_id)
    .execute(pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "organizationId", "createdAt") VALUES ($1, 'Deploy Proj', $2, $3)"#,
    )
    .bind(&project_id)
    .bind(&org_id)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt") VALUES ($1, 'production', $2, $3)"#,
    )
    .bind(&env_id)
    .bind(&project_id)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert env");

    let enc_key = cipher.encrypt(ssh_private_key_pem).expect("encrypt ssh key");
    sqlx::query(
        r#"INSERT INTO "ssh-key" ("sshKeyId", "name", "privateKey", "publicKey", "organizationId", "createdAt") VALUES ($1, 'Deploy Key', $2, 'ssh-ed25519 AAAA', $3, $4)"#,
    )
    .bind(&ssh_key_id)
    .bind(&enc_key)
    .bind(&org_id)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert ssh key");

    sqlx::query(
        r#"INSERT INTO "server" ("serverId", "name", "ipAddress", "port", "username", "appName", "sshKeyId", "organizationId", "createdAt") VALUES ($1, 'Remote Node', '127.0.0.1', $2, 'root', 'srv-b', $3, $4, $5)"#,
    )
    .bind(&server_id)
    .bind(i32::from(ssh_port))
    .bind(&ssh_key_id)
    .bind(&org_id)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert server");

    let enc_reg_pass = cipher.encrypt(SECRET_REG_PASS).expect("encrypt reg pass");
    sqlx::query(
        r#"INSERT INTO "registry" ("registryId", "registryName", "username", "password", "registryUrl", "selfHosted", "imagePrefix", "organizationId", "createdAt") VALUES ($1, 'TestReg', 'reguser', $2, 'ghcr.io', 'cloud'::"RegistryType", 'acme', $3, $4)"#,
    )
    .bind(&registry_id)
    .bind(&enc_reg_pass)
    .bind(&org_id)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert registry");

    SeedFixture {
        org_id,
        project_id,
        env_id,
        ssh_key_id,
        server_id,
        registry_id,
    }
}

async fn wait_for_deployment_terminal(pool: &PgPool, deployment_id: &str) -> (String, String, Option<String>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let row = sqlx::query(
            r#"SELECT "status"::text AS "status", "logPath", "errorMessage" FROM "deployment" WHERE "deploymentId" = $1 LIMIT 1"#,
        )
        .bind(deployment_id)
        .fetch_optional(pool)
        .await
        .expect("query deployment");
        if let Some(row) = row {
            let status: String = row.get("status");
            if status != "running" {
                return (status, row.get("logPath"), row.get("errorMessage"));
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for deployment {deployment_id} to reach terminal state"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_all_tests(pool: PgPool, base_dir: PathBuf) {
    let paths = BasePaths::new(base_dir.clone());
    let secrets = resolve_secrets(
        |key| match key {
            "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
            _ => None,
        },
        false,
    )
    .expect("resolve secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let ssh_server = start_recording_ssh_server().await;
    let fixture = seed_base_fixture(&pool, &cipher, ssh_server.port, &ssh_server.client_pem).await;
    let _ = (&fixture.org_id, &fixture.project_id, &fixture.ssh_key_id);

    // 1. Path confinement unit check (no DB write).
    assert!(resolve_log_file_path(&paths, "../escape", "dep-1").is_err());
    assert!(resolve_log_file_path(&paths, "valid-app", "../escape").is_err());
    assert!(resolve_log_file_path(&paths, "a/b", "dep-1").is_err());
    assert!(resolve_log_file_path(&paths, "valid-app", "dep\0bad").is_err());
    let ok_path = resolve_log_file_path(&paths, "valid-app", "dep-1").expect("valid log path");
    assert!(ok_path.starts_with(paths.logs_path().join("valid-app")));

    let ssh_pool = SshPool::new(SshPoolConfig::default());
    let deps = DeployerDeps::new(
        pool.clone(),
        FieldCipher::new(&secrets, None).expect("cipher clone"),
        ssh_pool.clone(),
        None,
        paths.clone(),
    );
    let queue = DeploymentQueue::new(Arc::new(|_| 2), make_processor(deps));

    // 2. Remote application deploy: quotes args, uses --password-stdin, syncs Traefik YAML, leaks zero secrets.
    let now = Utc::now().to_rfc3339();
    let app_id = "app-docker-1";
    let app_name = "my-docker-app";
    let enc_env = cipher
        .encrypt(&format!("API_TOKEN={SECRET_ENV_VALUE}\nPORT=3000"))
        .expect("encrypt env");
    sqlx::query(
        r#"
        INSERT INTO "application" (
            "applicationId", "name", "appName", "env", "sourceType", "dockerImage",
            "applicationStatus", "buildType", "replicas", "createdAt",
            "environmentId", "serverId", "registryId"
        ) VALUES (
            $1, 'My Docker App', $2, $3, 'docker', 'ghcr.io/acme/web:v1',
            'idle', 'dockerfile', 2, $4,
            $5, $6, $7
        )
        "#,
    )
    .bind(app_id)
    .bind(app_name)
    .bind(&enc_env)
    .bind(&now)
    .bind(&fixture.env_id)
    .bind(&fixture.server_id)
    .bind(&fixture.registry_id)
    .execute(&pool)
    .await
    .expect("insert application");

    sqlx::query(
        r#"
        INSERT INTO "domain" (
            "domainId", "host", "https", "port", "path", "domainType",
            "certificateType", "internalPath", "stripPath", "createdAt",
            "applicationId", "forwardAuthEnabled", "enabled"
        ) VALUES (
            'dom-1', 'app.example.com', true, 3000, '/', 'application',
            'letsencrypt', '/', false, $1,
            $2, false, true
        )
        "#,
    )
    .bind(&now)
    .bind(app_id)
    .execute(&pool)
    .await
    .expect("insert domain");

    let dep1_id = "dep-app-1";
    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: app_id.to_owned(),
                },
                payload: json!({
                    "deploymentId": dep1_id,
                    "title": "Initial Deploy",
                    "type": "deploy",
                }),
            },
        )
        .await
        .expect("enqueue app deploy");

    let (status, log_path, err_msg) = wait_for_deployment_terminal(&pool, dep1_id).await;
    assert_eq!(status, "done", "expected app deploy done, got error={err_msg:?}");
    assert!(err_msg.is_none());
    assert!(PathBuf::from(&log_path).starts_with(paths.logs_path().join(app_name)));

    let app_status: String = sqlx::query_scalar(
        r#"SELECT "applicationStatus"::text FROM "application" WHERE "applicationId" = $1"#,
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("query app status");
    assert_eq!(app_status, "done");

    let log_content = std::fs::read_to_string(&log_path).expect("read log file");
    let key_snippet = &ssh_server.client_pem[..40];
    assert!(!log_content.contains(SECRET_ENV_VALUE), "env secret leaked into log!");
    assert!(!log_content.contains(SECRET_REG_PASS), "registry password leaked into log!");
    assert!(!log_content.contains(key_snippet), "SSH key leaked into log!");

    let cmds = ssh_server.commands.lock().unwrap().clone();
    let stdins = ssh_server.stdins.lock().unwrap().clone();
    assert!(
        cmds.iter().any(|c| c.contains("docker login") && c.contains("--password-stdin")),
        "expected docker login --password-stdin, got {cmds:?}"
    );
    assert!(
        cmds.iter().all(|c| !c.contains(SECRET_REG_PASS) && !c.contains(key_snippet)),
        "secret leaked in SSH argv: {cmds:?}"
    );
    assert!(
        stdins.iter().any(|s| s.command.contains("docker login") && s.stdin.contains(SECRET_REG_PASS)),
        "expected registry password sent via stdin"
    );
    assert!(
        cmds.iter().any(|c| c.contains("docker service create") && c.contains("'my-docker-app'")),
        "expected quoted docker service create, got {cmds:?}"
    );
    assert!(
        stdins
            .iter()
            .any(|s| s.command.contains("/etc/dokploy/traefik/dynamic/my-docker-app.yml")
                && s.stdin.contains("app.example.com")),
        "expected Traefik YAML synced over stdin"
    );

    // 3. FIFO serialization per app (non-blocking enqueue).
    ssh_server.behavior.lock().unwrap().events.lock().unwrap().clear();
    ssh_server.behavior.lock().unwrap().delay_on_service_ms = 200;
    ssh_server.behavior.lock().unwrap().service_exists = true;

    let fifo_t0 = tokio::time::Instant::now();
    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-fifo-1", "type": "redeploy" }),
            },
        )
        .await
        .expect("enqueue fifo 1");
    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-fifo-2", "type": "redeploy" }),
            },
        )
        .await
        .expect("enqueue fifo 2");
    assert!(
        fifo_t0.elapsed() < Duration::from_millis(150),
        "queue.add must be non-blocking"
    );

    let (s1, _, e1) = wait_for_deployment_terminal(&pool, "dep-fifo-1").await;
    let (s2, _, e2) = wait_for_deployment_terminal(&pool, "dep-fifo-2").await;
    assert_eq!(s1, "done", "fifo-1 err={e1:?}");
    assert_eq!(s2, "done", "fifo-2 err={e2:?}");
    let events = ssh_server.behavior.lock().unwrap().events.lock().unwrap().clone();
    assert_eq!(events.len(), 4, "expected start/end for both FIFO jobs: {events:?}");
    assert!(events[0].starts_with("start:") && events[1].starts_with("end:"));
    assert!(events[2].starts_with("start:") && events[3].starts_with("end:"));

    // 4. Failed remote deploy marks error & redacts stderr secrets.
    {
        let mut b = ssh_server.behavior.lock().unwrap();
        b.delay_on_service_ms = 0;
        b.fail_on_service_cmd = true;
        b.fail_stderr = format!("boom leaking {SECRET_ENV_VALUE} and {SECRET_REG_PASS}");
    }
    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-fail-1", "type": "redeploy" }),
            },
        )
        .await
        .expect("enqueue failing deploy");

    let (fail_status, fail_log_path, fail_err) = wait_for_deployment_terminal(&pool, "dep-fail-1").await;
    assert_eq!(fail_status, "error");
    let fail_err_str = fail_err.unwrap_or_default();
    assert!(!fail_err_str.contains(SECRET_ENV_VALUE), "env secret leaked in errorMessage!");
    assert!(!fail_err_str.contains(SECRET_REG_PASS), "reg pass leaked in errorMessage!");
    let fail_log = std::fs::read_to_string(&fail_log_path).expect("read fail log");
    assert!(!fail_log.contains(SECRET_ENV_VALUE), "env secret leaked in fail log!");
    assert!(!fail_log.contains(SECRET_REG_PASS), "reg pass leaked in fail log!");

    let app_status_err: String = sqlx::query_scalar(
        r#"SELECT "applicationStatus"::text FROM "application" WHERE "applicationId" = $1"#,
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("query app status");
    assert_eq!(app_status_err, "error");

    // 5. Remote compose deploy writes compose YAML + .env over stdin and updates status.
    {
        let mut b = ssh_server.behavior.lock().unwrap();
        b.fail_on_service_cmd = false;
        b.fail_stderr.clear();
        // Unrelated service name must NOT trigger a conflict.
        b.service_ls_stdout = "other-app\n".to_owned();
    }
    ssh_server.commands.lock().unwrap().clear();
    ssh_server.stdins.lock().unwrap().clear();

    let cmp_id = "cmp-1";
    let cmp_name = "my-compose-stack";
    let cmp_yaml = "services:\n  web:\n    image: nginx:alpine\n";
    let enc_cmp_env = cipher
        .encrypt(&format!("DB_SECRET={SECRET_COMPOSE_ENV}"))
        .expect("encrypt compose env");
    sqlx::query(
        r#"
        INSERT INTO "compose" (
            "composeId", "name", "appName", "env", "composeFile",
            "sourceType", "composeType", "createEnvFile", "composePath",
            "composeStatus", "environmentId", "serverId", "createdAt"
        ) VALUES (
            $1, 'My Compose', $2, $3, $4,
            'raw', 'docker-compose', true, './docker-compose.yml',
            'idle', $5, $6, $7
        )
        "#,
    )
    .bind(cmp_id)
    .bind(cmp_name)
    .bind(&enc_cmp_env)
    .bind(cmp_yaml)
    .bind(&fixture.env_id)
    .bind(&fixture.server_id)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("insert compose");

    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Compose {
                    compose_id: cmp_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-cmp-1", "type": "deploy" }),
            },
        )
        .await
        .expect("enqueue compose deploy");

    let (cmp_status, cmp_log_path, cmp_err) = wait_for_deployment_terminal(&pool, "dep-cmp-1").await;
    assert_eq!(cmp_status, "done", "compose deploy error={cmp_err:?}");
    let cmp_db_status: String = sqlx::query_scalar(
        r#"SELECT "composeStatus"::text FROM "compose" WHERE "composeId" = $1"#,
    )
    .bind(cmp_id)
    .fetch_one(&pool)
    .await
    .expect("query compose status");
    assert_eq!(cmp_db_status, "done");

    let cmp_log = std::fs::read_to_string(&cmp_log_path).expect("read compose log");
    assert!(!cmp_log.contains(SECRET_COMPOSE_ENV), "compose secret leaked into log!");
    assert!(
        !cmp_log.contains("conflict"),
        "unrelated service 'other-app' must not emit conflict warning: {cmp_log}"
    );

    let cmp_cmds = ssh_server.commands.lock().unwrap().clone();
    let cmp_stdins = ssh_server.stdins.lock().unwrap().clone();
    assert!(
        cmp_cmds.iter().all(|c| !c.contains(SECRET_COMPOSE_ENV)),
        "compose secret leaked into argv: {cmp_cmds:?}"
    );
    assert!(
        cmp_stdins.iter().any(|s| s.command.contains("docker-compose.yml") && s.stdin.contains("nginx:alpine")),
        "expected compose YAML sent via stdin"
    );
    assert!(
        cmp_stdins
            .iter()
            .any(|s| s.command.starts_with("umask 077 &&")
                && s.command.contains("chmod 600")
                && s.command.contains(".env")
                && s.stdin.contains(SECRET_COMPOSE_ENV)),
        "expected .env sent via stdin with umask 077 && chmod 600, got {cmp_stdins:?}"
    );
    let conflict_idx = cmp_cmds
        .iter()
        .position(|c| c.contains("docker service ls"))
        .expect("expected Swarm conflict check before docker compose up");
    let up_idx = cmp_cmds
        .iter()
        .position(|c| c.contains("'docker' 'compose'") && c.contains("'up' '-d' '--remove-orphans'"))
        .expect("expected docker compose up -d --remove-orphans");
    assert!(
        conflict_idx < up_idx,
        "Swarm conflict check ({conflict_idx}) must run before docker compose up ({up_idx}): {cmp_cmds:?}"
    );
    assert!(
        cmp_cmds[conflict_idx].contains("$1 == app"),
        "conflict awk must match exact service name ($1 == app), got: {}",
        cmp_cmds[conflict_idx]
    );

    // 5a. Exact-name Swarm service conflict fails cleanly BEFORE docker compose up.
    ssh_server.commands.lock().unwrap().clear();
    ssh_server.behavior.lock().unwrap().service_ls_stdout = format!("{cmp_name}\n");
    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Compose {
                    compose_id: cmp_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-cmp-conflict-1", "type": "deploy" }),
            },
        )
        .await
        .expect("enqueue conflicting compose deploy");

    let (conf_status, _, conf_err) = wait_for_deployment_terminal(&pool, "dep-cmp-conflict-1").await;
    assert_eq!(conf_status, "error");
    assert!(
        conf_err
            .unwrap_or_default()
            .contains("Swarm service conflict detected"),
        "expected Swarm service conflict error"
    );
    assert!(
        ssh_server
            .commands
            .lock()
            .unwrap()
            .iter()
            .all(|c| !c.contains("'docker' 'compose'")),
        "docker compose up must NOT run when Swarm conflict is detected"
    );
    ssh_server.behavior.lock().unwrap().service_ls_stdout.clear();

    // 5b. dockerContextPath ("./apps/web") is resolved relative to build_dir.
    ssh_server.commands.lock().unwrap().clear();
    let ctx_app_id = "app-ctx-1";
    let ctx_app_name = "ctx-app";
    sqlx::query(
        r#"
        INSERT INTO "application" (
            "applicationId", "name", "appName", "sourceType", "buildType",
            "dockerfile", "dockerContextPath", "applicationStatus", "replicas",
            "createdAt", "environmentId", "serverId"
        ) VALUES (
            $1, 'Ctx App', $2, 'git', 'dockerfile',
            'apps/web/Dockerfile', './apps/web', 'idle', 1,
            $3, $4, $5
        )
        "#,
    )
    .bind(ctx_app_id)
    .bind(ctx_app_name)
    .bind(&now)
    .bind(&fixture.env_id)
    .bind(&fixture.server_id)
    .execute(&pool)
    .await
    .expect("insert ctx application");

    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: ctx_app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-ctx-1", "type": "deploy" }),
            },
        )
        .await
        .expect("enqueue ctx app deploy");

    let (ctx_status, _, ctx_err) = wait_for_deployment_terminal(&pool, "dep-ctx-1").await;
    assert_eq!(ctx_status, "done", "ctx deploy err={ctx_err:?}");
    let ctx_cmds = ssh_server.commands.lock().unwrap().clone();
    assert!(
        ctx_cmds.iter().any(|c| c.contains("'docker' 'build'")
            && c.ends_with("'/etc/dokploy/applications/ctx-app/code/apps/web'")),
        "expected dockerContextPath resolved under build_dir, got {ctx_cmds:?}"
    );

    // 5c. Corrupted enc:v1: registry password fails cleanly instead of passing ciphertext.
    ssh_server.commands.lock().unwrap().clear();
    let bad_reg_id = "reg-bad-1";
    let bad_app_id = "app-bad-reg-1";
    sqlx::query(
        r#"INSERT INTO "registry" ("registryId", "registryName", "username", "password", "registryUrl", "selfHosted", "imagePrefix", "organizationId", "createdAt") VALUES ($1, 'BadReg', 'reguser', 'enc:v1:corrupted-ciphertext', 'ghcr.io', 'cloud'::"RegistryType", 'acme', $2, $3)"#,
    )
    .bind(bad_reg_id)
    .bind(&fixture.org_id)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("insert bad registry");

    sqlx::query(
        r#"
        INSERT INTO "application" (
            "applicationId", "name", "appName", "sourceType", "dockerImage",
            "applicationStatus", "buildType", "replicas", "createdAt",
            "environmentId", "serverId", "registryId"
        ) VALUES (
            $1, 'Bad Reg App', 'bad-reg-app', 'docker', 'ghcr.io/acme/web:v1',
            'idle', 'dockerfile', 1, $2,
            $3, $4, $5
        )
        "#,
    )
    .bind(bad_app_id)
    .bind(&now)
    .bind(&fixture.env_id)
    .bind(&fixture.server_id)
    .bind(bad_reg_id)
    .execute(&pool)
    .await
    .expect("insert bad reg application");

    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: bad_app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-badreg-1", "type": "deploy" }),
            },
        )
        .await
        .expect("enqueue bad reg deploy");

    let (bad_status, _, bad_err) = wait_for_deployment_terminal(&pool, "dep-badreg-1").await;
    assert_eq!(bad_status, "error");
    let bad_err_msg = bad_err.unwrap_or_default();
    assert!(
        bad_err_msg.contains("failed to decrypt registry password"),
        "expected decrypt failure error, got {bad_err_msg:?}"
    );
    assert!(
        !bad_err_msg.contains("enc:v1:corrupted-ciphertext"),
        "ciphertext must not leak into errorMessage: {bad_err_msg:?}"
    );
    assert!(
        ssh_server
            .commands
            .lock()
            .unwrap()
            .iter()
            .all(|c| !c.contains("docker login")),
        "corrupted registry password must never invoke docker login"
    );

    // 5d. Mid-flight cancellation does NOT overwrite owning applicationStatus.
    ssh_server.behavior.lock().unwrap().delay_on_service_ms = 300;
    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-midcancel-1", "type": "redeploy" }),
            },
        )
        .await
        .expect("enqueue mid-flight cancel deploy");

    let wait_running = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st: Option<String> = sqlx::query_scalar(
            r#"SELECT "status"::text FROM "deployment" WHERE "deploymentId" = 'dep-midcancel-1'"#,
        )
        .fetch_optional(&pool)
        .await
        .expect("poll running");
        if st.as_deref() == Some("running") {
            break;
        }
        assert!(tokio::time::Instant::now() < wait_running, "timed out waiting for running");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    sqlx::query(
        r#"UPDATE "deployment" SET "status" = 'cancelled'::"deploymentStatus" WHERE "deploymentId" = 'dep-midcancel-1'"#,
    )
    .execute(&pool)
    .await
    .expect("cancel mid-flight deployment");
    sqlx::query(
        r#"UPDATE "application" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "applicationId" = $1"#,
    )
    .bind(app_id)
    .execute(&pool)
    .await
    .expect("reset applicationStatus to idle");

    tokio::time::sleep(Duration::from_millis(500)).await;
    ssh_server.behavior.lock().unwrap().delay_on_service_ms = 0;

    let mid_dep_status: String = sqlx::query_scalar(
        r#"SELECT "status"::text FROM "deployment" WHERE "deploymentId" = 'dep-midcancel-1'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("query mid-flight deployment");
    let mid_app_status: String = sqlx::query_scalar(
        r#"SELECT "applicationStatus"::text FROM "application" WHERE "applicationId" = $1"#,
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .expect("query mid-flight applicationStatus");
    assert_eq!(mid_dep_status, "cancelled", "mid-flight cancelled deployment must stay cancelled");
    assert_eq!(
        mid_app_status, "idle",
        "mid-flight cancelled deployment must NOT overwrite applicationStatus"
    );

    // 6. Pre-cancelled deployment is not overwritten and executes no SSH commands.
    ssh_server.commands.lock().unwrap().clear();
    let cancelled_log = resolve_log_file_path(&paths, app_name, "dep-cancelled-1").unwrap();
    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "status", "logPath", "applicationId", "serverId", "createdAt"
        ) VALUES (
            'dep-cancelled-1', 'Cancelled Deploy', 'cancelled'::"deploymentStatus", $1, $2, $3, $4
        )
        "#,
    )
    .bind(cancelled_log.to_string_lossy().as_ref())
    .bind(app_id)
    .bind(&fixture.server_id)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("insert cancelled deployment");

    queue
        .add(
            "deploy".to_owned(),
            DeploymentJob {
                server_id: Some(fixture.server_id.clone()),
                target: DeploymentTarget::Application {
                    application_id: app_id.to_owned(),
                },
                payload: json!({ "deploymentId": "dep-cancelled-1", "type": "deploy" }),
            },
        )
        .await
        .expect("enqueue cancelled deploy");

    tokio::time::sleep(Duration::from_millis(250)).await;
    let stayed_status: String = sqlx::query_scalar(
        r#"SELECT "status"::text FROM "deployment" WHERE "deploymentId" = 'dep-cancelled-1'"#,
    )
    .fetch_one(&pool)
    .await
    .expect("query cancelled deployment");
    assert_eq!(stayed_status, "cancelled");
    assert!(
        ssh_server.commands.lock().unwrap().is_empty(),
        "cancelled deployment must not execute SSH commands"
    );

    queue.close().await;
}

#[tokio::test]
async fn test_api_workloads_b_against_postgres16() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping test_api_workloads_b_against_postgres16: TEST_DATABASE_URL not set");
        return;
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base_dir =
        std::env::temp_dir().join(format!("dogploy-wl-b-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&base_dir).expect("create temp base dir");

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let res = tokio::spawn(run_all_tests(pool.clone(), base_dir.clone())).await;
    teardown_temp_db(&admin_url, &db_name, pool).await;
    let _ = std::fs::remove_dir_all(&base_dir);
    res.expect("api_workloads_b test body panicked");
}

#[tokio::test]
async fn test_application_router_against_postgres16() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping test_application_router_against_postgres16: TEST_DATABASE_URL not set");
        return;
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base_dir =
        std::env::temp_dir().join(format!("dogploy-app-router-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&base_dir).expect("create temp base dir");

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let res = tokio::spawn(run_application_router_tests(pool.clone(), base_dir.clone())).await;
    teardown_temp_db(&admin_url, &db_name, pool).await;
    let _ = std::fs::remove_dir_all(&base_dir);
    res.expect("application router test body panicked");
}

async fn run_application_router_tests(pool: PgPool, base_dir: PathBuf) {
    use dogploy_auth::AuthState;
    use dogploy_crypto::ENCRYPTION_PREFIX;
    use dogploy_server::api::{build_trpc_router, AppServices};
    use dogploy_trpc::TrpcContext;

    let secrets = resolve_secrets(
        |key| match key {
            "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
            _ => None,
        },
        false,
    )
    .expect("secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
    let paths = BasePaths::new(base_dir.clone());
    let ssh = SshPool::new(SshPoolConfig::default());
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));

    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let processed_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    let started_c = Arc::clone(&started);
    let release_c = Arc::clone(&release);
    let processed_c = Arc::clone(&processed_ids);
    let queue = DeploymentQueue::new(
        Arc::new(|_| 2),
        Arc::new(move |job| {
            let started = Arc::clone(&started_c);
            let release = Arc::clone(&release_c);
            let processed = Arc::clone(&processed_c);
            Box::pin(async move {
                if let Some(dep_id) = job.data.payload.get("deploymentId").and_then(|v| v.as_str()) {
                    processed.lock().unwrap().push(dep_id.to_owned());
                }
                started.notify_waiters();
                release.notified().await;
                Ok(())
            })
        }),
    );

    let services = Arc::new(AppServices::new(
        pool.clone(),
        cipher,
        ssh,
        None,
        queue.clone(),
        auth,
        paths.clone(),
        false,
    ));
    struct TestRouter(dogploy_trpc::TrpcRouter);
    impl TestRouter {
        async fn call_query(
            &self,
            path: &str,
            input: serde_json::Value,
            ctx: TrpcContext,
        ) -> Result<serde_json::Value, (String, String)> {
            let encoded = serde_json::to_string(&json!({ "json": input })).unwrap();
            let query = format!("input={}", url_encode(&encoded));
            let (_st, _hdr, body) = self
                .0
                .handle_http(axum::http::Method::GET, path, &query, &[], ctx)
                .await;
            parse_trpc_body(&body)
        }

        async fn call_mutation(
            &self,
            path: &str,
            input: serde_json::Value,
            ctx: TrpcContext,
        ) -> Result<serde_json::Value, (String, String)> {
            let encoded = serde_json::to_vec(&json!({ "json": input })).unwrap();
            let (_st, _hdr, body) = self
                .0
                .handle_http(axum::http::Method::POST, path, "", &encoded, ctx)
                .await;
            parse_trpc_body(&body)
        }
    }
    fn url_encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len() * 3);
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
    fn parse_trpc_body(body: &[u8]) -> Result<serde_json::Value, (String, String)> {
        let v: serde_json::Value = serde_json::from_slice(body).expect("valid json response");
        if let Some(err) = v.get("error") {
            let code = err
                .pointer("/json/data/code")
                .and_then(|c| c.as_str())
                .unwrap_or("UNKNOWN")
                .to_owned();
            let msg = err
                .pointer("/json/message")
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .to_owned();
            Err((code, msg))
        } else {
            Ok(v.pointer("/result/data/json")
                .or_else(|| v.pointer("/result/data"))
                .cloned()
                .unwrap_or(serde_json::Value::Null))
        }
    }
    let router = TestRouter(build_trpc_router(services));

    // Seed Org A (owner + restricted member) and Org B (owner)
    let now = Utc::now().naive_utc();
    let now_str = Utc::now().to_rfc3339();
    for (uid, email, name) in [
        ("owner-a", "owner-a@example.com", "Owner A"),
        ("member-a", "member-a@example.com", "Member A"),
        ("owner-b", "owner-b@example.com", "Owner B"),
    ] {
        sqlx::query(
            r#"INSERT INTO "user" (
                "id", "firstName", "lastName", "createdAt", "created_at",
                "email", "email_verified", "updated_at", "role", "two_factor_enabled"
               )
               VALUES ($1, $2, '', $3, $4, $5, true, $4, 'user', false)"#,
        )
        .bind(uid)
        .bind(name)
        .bind(&now_str)
        .bind(now)
        .bind(email)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (oid, name, slug, owner_id) in [
        ("org-a", "Org A", "org-a", "owner-a"),
        ("org-b", "Org B", "org-b", "owner-b"),
    ] {
        sqlx::query(
            r#"INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
               VALUES ($1, $2, $3, $4, $5)"#,
        )
        .bind(oid)
        .bind(name)
        .bind(slug)
        .bind(now)
        .bind(owner_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        r#"INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
           VALUES ('mem-oa', 'org-a', 'owner-a', 'owner', $1, true),
                  ('mem-ob', 'org-b', 'owner-b', 'owner', $1, true)"#,
    )
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default",
           "canCreateServices", "canDeleteServices", "accesedProjects", "accessedEnvironments", "accesedServices")
           VALUES ('mem-ma', 'org-a', 'member-a', 'member', $1, true, false, false, $2, $3, $4)"#,
    )
    .bind(now)
    .bind(vec!["proj-a1"])
    .bind(vec!["env-a1"])
    .bind(Vec::<String>::new())
    .execute(&pool)
    .await
    .unwrap();

    for (pid, name, oid) in [
        ("proj-a1", "Project A1", "org-a"),
        ("proj-b1", "Project B1", "org-b"),
    ] {
        sqlx::query(
            r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId")
               VALUES ($1, $2, $3, $4)"#,
        )
        .bind(pid)
        .bind(name)
        .bind(&now_str)
        .bind(oid)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (eid, name, pid) in [
        ("env-a1", "production", "proj-a1"),
        ("env-a2", "staging", "proj-a1"),
        ("env-b1", "production", "proj-b1"),
    ] {
        sqlx::query(
            r#"INSERT INTO "environment" ("environmentId", "name", "createdAt", "projectId")
               VALUES ($1, $2, $3, $4)"#,
        )
        .bind(eid)
        .bind(name)
        .bind(&now_str)
        .bind(pid)
        .execute(&pool)
        .await
        .unwrap();
    }

    let expires = now + chrono::Duration::hours(1);
    for (uid, org_id) in [("owner-a", "org-a"), ("member-a", "org-a"), ("owner-b", "org-b")] {
        sqlx::query(
            r#"INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
               VALUES ($1, $2, $3, $4, $4, $5, $6)"#,
        )
        .bind(format!("sess-{uid}"))
        .bind(expires)
        .bind(format!("tok-{uid}"))
        .bind(now)
        .bind(uid)
        .bind(org_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let make_ctx = |user_id: &str, org_id: &str, role: &str| TrpcContext {
        session: Some(json!({
            "sessionId": format!("sess-{user_id}"),
            "userId": user_id,
            "email": format!("{user_id}@example.com"),
            "name": user_id,
            "role": role,
            "activeOrganizationId": org_id,
            "twoFactorEnabled": false,
            "expiresAt": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
        })),
        request_headers: axum::http::HeaderMap::new(),
        client_ip: None,
    };

    let owner_a = make_ctx("owner-a", "org-a", "owner");
    let member_a = make_ctx("member-a", "org-a", "member");
    let owner_b = make_ctx("owner-b", "org-b", "owner");

    // 1. Create application in Org A
    let created = router
        .call_mutation(
            "application.create",
            json!({
                "name": "Alpha App",
                "appName": "alpha-app-1",
                "description": "100% pure_app test",
                "environmentId": "env-a1"
            }),
            owner_a.clone(),
        )
        .await
        .expect("application.create");
    let app_id = created["applicationId"].as_str().unwrap().to_owned();
    assert_eq!(created["appName"], "alpha-app-1");

    // Member without service:create cannot create
    let err = router
        .call_mutation(
            "application.create",
            json!({ "name": "Nope", "environmentId": "env-a1" }),
            member_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.0, "FORBIDDEN");

    // Org B cannot create inside Org A env
    let err = router
        .call_mutation(
            "application.create",
            json!({ "name": "Cross", "environmentId": "env-a1" }),
            owner_b.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.0, "FORBIDDEN");

    // 2. Cross-org & member isolation on `one`
    let err = router
        .call_query(
            "application.one",
            json!({ "applicationId": app_id }),
            owner_b.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.0, "FORBIDDEN");

    let err = router
        .call_query(
            "application.one",
            json!({ "applicationId": app_id }),
            member_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.0, "FORBIDDEN");

    // 3. saveEnvironment encrypts env, buildArgs, buildSecrets with enc:v1:
    let saved_env = router
        .call_mutation(
            "application.saveEnvironment",
            json!({
                "applicationId": app_id,
                "env": "API_KEY=super-secret-env-val",
                "buildArgs": "BUILD_ARG=secret-arg",
                "buildSecrets": "BUILD_SEC=secret-bs",
                "createEnvFile": true
            }),
            owner_a.clone(),
        )
        .await
        .expect("saveEnvironment");
    assert_eq!(saved_env, json!(true));

    let raw_row = sqlx::query(
        r#"SELECT "env", "buildArgs", "buildSecrets" FROM "application" WHERE "applicationId" = $1"#,
    )
    .bind(&app_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let raw_env: String = raw_row.get("env");
    let raw_ba: String = raw_row.get("buildArgs");
    let raw_bs: String = raw_row.get("buildSecrets");
    assert!(raw_env.starts_with(ENCRYPTION_PREFIX), "env must be enc:v1:");
    assert!(!raw_env.contains("super-secret-env-val"));
    assert!(raw_ba.starts_with(ENCRYPTION_PREFIX));
    assert!(raw_bs.starts_with(ENCRYPTION_PREFIX));

    let fetched = router
        .call_query(
            "application.one",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("application.one");
    assert_eq!(fetched["env"], "API_KEY=super-secret-env-val");
    assert_eq!(fetched["buildArgs"], "BUILD_ARG=secret-arg");
    assert_eq!(fetched["buildSecrets"], "BUILD_SEC=secret-bs");

    // Corrupt ciphertext -> application.one fails closed without leaking raw enc:v1:
    sqlx::query(r#"UPDATE "application" SET "env" = 'enc:v1:corrupted-ciphertext' WHERE "applicationId" = $1"#)
        .bind(&app_id)
        .execute(&pool)
        .await
        .unwrap();
    let dec_err = router
        .call_query(
            "application.one",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(dec_err.0, "INTERNAL_SERVER_ERROR");
    assert!(!dec_err.1.contains("enc:v1:"));
    assert!(!dec_err.1.contains("corrupted-ciphertext"));

    // Restore valid encrypted env
    router
        .call_mutation(
            "application.saveEnvironment",
            json!({ "applicationId": app_id, "env": "OK=1", "createEnvFile": true }),
            owner_a.clone(),
        )
        .await
        .unwrap();

    // 4. saveBuildType validates enum + updates
    let err = router
        .call_mutation(
            "application.saveBuildType",
            json!({ "applicationId": app_id, "buildType": "bogus_type" }),
            owner_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.0, "BAD_REQUEST");

    router
        .call_mutation(
            "application.saveBuildType",
            json!({
                "applicationId": app_id,
                "buildType": "dockerfile",
                "dockerfile": "Dockerfile.prod"
            }),
            owner_a.clone(),
        )
        .await
        .unwrap();

    // 5. saveDockerProvider encrypts password
    router
        .call_mutation(
            "application.saveDockerProvider",
            json!({
                "applicationId": app_id,
                "dockerImage": "nginx:1.27",
                "username": "reguser",
                "password": "my-registry-password"
            }),
            owner_a.clone(),
        )
        .await
        .unwrap();
    let raw_pw: String = sqlx::query_scalar(
        r#"SELECT "password" FROM "application" WHERE "applicationId" = $1"#,
    )
    .bind(&app_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(raw_pw.starts_with(ENCRYPTION_PREFIX));
    assert!(!raw_pw.contains("my-registry-password"));

    // 6. refreshToken rotates token & disconnectGitProvider resets fields
    router
        .call_mutation(
            "application.refreshToken",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .unwrap();
    router
        .call_mutation(
            "application.disconnectGitProvider",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .unwrap();

    // 7. search escapes LIKE wildcards (% and _) and isolates org
    let search_res = router
        .call_query(
            "application.search",
            json!({ "q": "100% pure_app", "limit": 20, "offset": 0 }),
            owner_a.clone(),
        )
        .await
        .expect("search");
    assert_eq!(search_res["total"], 1);

    let search_wildcard = router
        .call_query(
            "application.search",
            json!({ "q": "%_%", "limit": 20, "offset": 0 }),
            owner_a.clone(),
        )
        .await
        .expect("search literal wildcard");
    assert_eq!(search_wildcard["total"], 0);

    let search_b = router
        .call_query(
            "application.search",
            json!({ "q": "Alpha", "limit": 20, "offset": 0 }),
            owner_b.clone(),
        )
        .await
        .expect("search org b");
    assert_eq!(search_b["total"], 0);

    // 8. deploy enqueues non-blocking onto DeploymentQueue
    router
        .call_mutation(
            "application.deploy",
            json!({ "applicationId": app_id, "title": "First deploy" }),
            owner_a.clone(),
        )
        .await
        .expect("deploy");
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("deploy job should start on DeploymentQueue without blocking HTTP");
    assert!(!processed_ids.lock().unwrap().is_empty());

    // Release blocked job and test redeploy + cancelDeployment
    release.notify_waiters();
    router
        .call_mutation(
            "application.redeploy",
            json!({ "applicationId": app_id, "title": "Second deploy" }),
            owner_a.clone(),
        )
        .await
        .expect("redeploy");
    release.notify_waiters();

    // 9. delete refuses when applicationStatus == 'running'
    router
        .call_mutation(
            "application.markRunning",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .unwrap();
    let del_err = router
        .call_mutation(
            "application.delete",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(del_err.0, "BAD_REQUEST");

    // Cancel deployment -> resets status to idle
    let cancelled = router
        .call_mutation(
            "application.cancelDeployment",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("cancelDeployment");
    assert_eq!(cancelled["success"], true);

    // 10. move validates target environment org and moves app
    let mv_err = router
        .call_mutation(
            "application.move",
            json!({ "applicationId": app_id, "targetEnvironmentId": "env-b1" }),
            owner_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(mv_err.0, "FORBIDDEN");

    let moved = router
        .call_mutation(
            "application.move",
            json!({ "applicationId": app_id, "targetEnvironmentId": "env-a2" }),
            owner_a.clone(),
        )
        .await
        .expect("move");
    assert_eq!(moved["environmentId"], "env-a2");

    // 11. readLogs validates input against injection
    let log_err = router
        .call_query(
            "application.readLogs",
            json!({ "applicationId": app_id, "tail": 100, "since": "1h; rm -rf /" }),
            owner_a.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(log_err.0, "BAD_REQUEST");

    // 12. readTraefikConfig & updateTraefikConfig
    let yaml = "http:\n  routers: {}\n";
    router
        .call_mutation(
            "application.updateTraefikConfig",
            json!({ "applicationId": app_id, "traefikConfig": yaml }),
            owner_a.clone(),
        )
        .await
        .expect("updateTraefikConfig");
    let read_cfg = router
        .call_query(
            "application.readTraefikConfig",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("readTraefikConfig");
    assert_eq!(read_cfg, json!(yaml));

    // 13. HA queries & setHighAvailability
    router
        .call_mutation(
            "application.setHighAvailability",
            json!({ "applicationId": app_id, "enabled": true }),
            owner_a.clone(),
        )
        .await
        .expect("setHighAvailability");
    let ha_status = router
        .call_query(
            "application.highAvailabilityStatus",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("highAvailabilityStatus");
    assert_eq!(ha_status["enabled"], true);

    // 14. clearDeployments + cleanQueues + delete
    router
        .call_mutation(
            "application.clearDeployments",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("clearDeployments");
    router
        .call_mutation(
            "application.cleanQueues",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("cleanQueues");
    let deleted = router
        .call_mutation(
            "application.delete",
            json!({ "applicationId": app_id }),
            owner_a.clone(),
        )
        .await
        .expect("delete");
    assert_eq!(deleted["applicationId"], app_id);

    // Verify gone
    let gone = router
        .call_query(
            "application.one",
            json!({ "applicationId": app_id }),
            owner_a,
        )
        .await
        .unwrap_err();
    assert_eq!(gone.0, "NOT_FOUND");

    release.notify_waiters();
    queue.close().await;
}

#[tokio::test]
async fn test_compose_router_against_postgres16() {
    use base64::Engine as _;
    use dogploy_auth::AuthState;
    use dogploy_server::api::{build_trpc_router, AppServices};
    use dogploy_trpc::TrpcContext;
    use tokio::sync::Notify;

    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping test_compose_router_against_postgres16: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    run_compose_router_test(pool.clone()).await;
    teardown_temp_db(&admin_url, &db_name, pool).await;

    async fn run_compose_router_test(pool: PgPool) {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let secrets = resolve_secrets(
            |key| match key {
                "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
                _ => None,
            },
            false,
        )
        .expect("secrets");
        let cipher = FieldCipher::new(&secrets, None).expect("cipher");
        let test_cipher = FieldCipher::new(&secrets, None).expect("test_cipher");
        let paths = BasePaths::new(std::env::temp_dir().join(format!(
            "dogploy-cmp-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        )));

        // Gate so we can assert deploy/redeploy return non-blocking while job is in-flight
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let started_p = Arc::clone(&started);
        let release_p = Arc::clone(&release);
        let queue = DeploymentQueue::new(
            Arc::new(|_| 1),
            Arc::new(move |_job| {
                let s = Arc::clone(&started_p);
                let r = Arc::clone(&release_p);
                Box::pin(async move {
                    s.notify_one();
                    r.notified().await;
                    Ok(())
                })
            }),
        );

        let ssh = SshPool::new(SshPoolConfig::default());
        let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));
        let services = Arc::new(AppServices::new(
            pool.clone(),
            cipher,
            ssh,
            None,
            queue.clone(),
            auth,
            paths,
            false,
        ));
        struct TestRouter(dogploy_trpc::TrpcRouter);
        impl TestRouter {
            async fn call_query(
                &self,
                path: &str,
                input: serde_json::Value,
                ctx: TrpcContext,
            ) -> Result<serde_json::Value, (String, String)> {
                let encoded = serde_json::to_string(&json!({ "json": input })).unwrap();
                let query = format!("input={}", url_encode(&encoded));
                let (_st, _hdr, body) = self
                    .0
                    .handle_http(axum::http::Method::GET, path, &query, &[], ctx)
                    .await;
                parse_trpc_body(&body)
            }
            async fn call_mutation(
                &self,
                path: &str,
                input: serde_json::Value,
                ctx: TrpcContext,
            ) -> Result<serde_json::Value, (String, String)> {
                let encoded = serde_json::to_vec(&json!({ "json": input })).unwrap();
                let (_st, _hdr, body) = self
                    .0
                    .handle_http(axum::http::Method::POST, path, "", &encoded, ctx)
                    .await;
                parse_trpc_body(&body)
            }
        }
        fn url_encode(s: &str) -> String {
            let mut out = String::with_capacity(s.len() * 3);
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
        fn parse_trpc_body(body: &[u8]) -> Result<serde_json::Value, (String, String)> {
            let v: serde_json::Value = serde_json::from_slice(body).expect("valid json response");
            if let Some(err) = v.get("error") {
                let code = err
                    .pointer("/json/data/code")
                    .and_then(|c| c.as_str())
                    .unwrap_or("UNKNOWN")
                    .to_owned();
                let msg = err
                    .pointer("/json/message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("")
                    .to_owned();
                Err((code, msg))
            } else {
                Ok(v.pointer("/result/data/json")
                    .or_else(|| v.pointer("/result/data"))
                    .cloned()
                    .unwrap_or(serde_json::Value::Null))
            }
        }
        fn make_ctx(user_id: &str, org_id: &str, role: &str) -> TrpcContext {
            TrpcContext {
                session: Some(json!({
                    "sessionId": format!("sess-{user_id}"),
                    "userId": user_id,
                    "email": format!("{user_id}@cmp.test"),
                    "name": user_id,
                    "role": role,
                    "activeOrganizationId": org_id,
                    "twoFactorEnabled": false,
                    "expiresAt": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
                })),
                request_headers: axum::http::HeaderMap::new(),
                client_ip: Some("127.0.0.1".to_owned()),
            }
        }
        let router = TestRouter(build_trpc_router(services));

        // Seed org A, org B, users, sessions, projects, environments, ssh keys
        let (org_a, org_b) = ("org-cmp-a", "org-cmp-b");
        let (user_a, user_b, user_m) = ("u-cmp-a", "u-cmp-b", "u-cmp-m");
        let (proj_a, proj_b) = ("proj-cmp-a", "proj-cmp-b");
        let (env_a1, env_a2, env_b) = ("env-cmp-a1", "env-cmp-a2", "env-cmp-b");
        let ssh_key_b = "ssh-cmp-b";

        for (uid, email) in [
            (user_a, "a@cmp.test"),
            (user_b, "b@cmp.test"),
            (user_m, "m@cmp.test"),
        ] {
            sqlx::query(
                r#"INSERT INTO "user" (
                    "id", "firstName", "lastName", "createdAt", "created_at",
                    "email", "email_verified", "updated_at", "role", "two_factor_enabled"
                ) VALUES ($1, $1, '', $2, $3, $4, true, $3, 'user', false)"#,
            )
            .bind(uid)
            .bind(&now_str)
            .bind(now.naive_utc())
            .bind(email)
            .execute(&pool)
            .await
            .expect("insert user");
        }
        for (oid, name, owner_id) in [(org_a, "Org A", user_a), (org_b, "Org B", user_b)] {
            sqlx::query(
                r#"INSERT INTO "organization" ("id", "name", "slug", "owner_id", "created_at") VALUES ($1, $2, $1, $3, $4)"#,
            )
            .bind(oid)
            .bind(name)
            .bind(owner_id)
            .bind(now.naive_utc())
            .execute(&pool)
            .await
            .expect("insert org");
        }
        for (mid, oid, uid, role) in [
            ("m-cmp-a", org_a, user_a, "owner"),
            ("m-cmp-b", org_b, user_b, "owner"),
            ("m-cmp-m", org_a, user_m, "member"),
        ] {
            sqlx::query(
                r#"INSERT INTO "member" (
                    "id", "organization_id", "user_id", "role", "created_at", "is_default",
                    "canCreateProjects", "canAccessToSSHKeys", "canCreateServices",
                    "canDeleteProjects", "canDeleteServices", "canAccessToDocker",
                    "canAccessToAPI", "canAccessToGitProviders", "canAccessToTraefikFiles",
                    "canDeleteEnvironments", "canCreateEnvironments",
                    "accesedProjects", "accessedEnvironments", "accesedServices"
                ) VALUES (
                    $1, $2, $3, $4, $5, true,
                    true, true, true,
                    true, true, true,
                    true, true, true,
                    true, true,
                    ARRAY[$6]::text[], ARRAY[$7]::text[], ARRAY[]::text[]
                )"#,
            )
            .bind(mid)
            .bind(oid)
            .bind(uid)
            .bind(role)
            .bind(now.naive_utc())
            .bind(proj_a)
            .bind(env_a1)
            .execute(&pool)
            .await
            .expect("insert member");
        }
        for (pid, name, oid) in [(proj_a, "Proj A", org_a), (proj_b, "Proj B", org_b)] {
            sqlx::query(
                r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId") VALUES ($1, $2, $3, $4)"#,
            )
            .bind(pid)
            .bind(name)
            .bind(&now_str)
            .bind(oid)
            .execute(&pool)
            .await
            .expect("insert project");
        }
        for (eid, name, pid) in [
            (env_a1, "prod", proj_a),
            (env_a2, "staging", proj_a),
            (env_b, "prod", proj_b),
        ] {
            sqlx::query(
                r#"INSERT INTO "environment" ("environmentId", "name", "projectId", "createdAt") VALUES ($1, $2, $3, $4)"#,
            )
            .bind(eid)
            .bind(name)
            .bind(pid)
            .bind(&now_str)
            .execute(&pool)
            .await
            .expect("insert env");
        }
        sqlx::query(
            r#"INSERT INTO "ssh-key" ("sshKeyId", "privateKey", "publicKey", "name", "createdAt", "organizationId")
               VALUES ($1, $2, 'ssh-ed25519 AAAA', 'key-b', $3, $4)"#,
        )
        .bind(ssh_key_b)
        .bind(test_cipher.encrypt("FAKE-KEY").expect("encrypt"))
        .bind(&now_str)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("insert ssh key");

        let owner_a = make_ctx(user_a, org_a, "owner");
        let owner_b = make_ctx(user_b, org_b, "owner");
        let member_a = make_ctx(user_m, org_a, "member");

        // 1. Create compose in org A with env + raw compose file
        let created = router
            .call_mutation(
                "compose.create",
                json!({
                    "name": "My_100% Stack",
                    "description": "demo compose stack",
                    "environmentId": env_a1,
                    "sourceType": "raw",
                    "composeType": "docker-compose",
                    "composeFile": "services:\n  web:\n    image: nginx:alpine\n  worker:\n    image: busybox\n",
                    "env": format!("SECRET_KEY={SECRET_COMPOSE_ENV}\nFOO=bar")
                }),
                owner_a.clone(),
            )
            .await
            .expect("compose.create");
        let cmp_id = created["composeId"].as_str().expect("composeId").to_owned();
        assert_eq!(created["env"], format!("SECRET_KEY={SECRET_COMPOSE_ENV}\nFOO=bar"));

        // Verify env is encrypted at rest with enc:v1:
        let raw_env: String = sqlx::query_scalar(r#"SELECT "env" FROM "compose" WHERE "composeId" = $1"#)
            .bind(&cmp_id)
            .fetch_one(&pool)
            .await
            .expect("query raw env");
        assert!(raw_env.starts_with("enc:v1:"), "expected enc:v1: prefix, got {raw_env}");
        assert!(!raw_env.contains(SECRET_COMPOSE_ENV));

        // 2. FK org check: cannot assign org B ssh key on create/update
        let bad_fk = router
            .call_mutation(
                "compose.update",
                json!({ "composeId": cmp_id, "customGitSSHKeyId": ssh_key_b }),
                owner_a.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_fk.0, "FORBIDDEN");

        // 3. Cross-org & member RBAC isolation
        let cross_one = router
            .call_query("compose.one", json!({ "composeId": cmp_id }), owner_b.clone())
            .await
            .unwrap_err();
        assert_eq!(cross_one.0, "FORBIDDEN");

        let member_one_denied = router
            .call_query("compose.one", json!({ "composeId": cmp_id }), member_a.clone())
            .await
            .unwrap_err();
        assert_eq!(member_one_denied.0, "FORBIDDEN");

        // 4. loadServices parses YAML services
        let svcs = router
            .call_query(
                "compose.loadServices",
                json!({ "composeId": cmp_id, "type": "cache" }),
                owner_a.clone(),
            )
            .await
            .expect("loadServices");
        let arr = svcs.as_array().expect("services array");
        assert!(arr.iter().any(|v| v == "web"));
        assert!(arr.iter().any(|v| v == "worker"));

        // 5. search escapes SQL LIKE wildcards (% and _)
        let found = router
            .call_query(
                "compose.search",
                json!({ "q": "100%", "limit": 10, "offset": 0 }),
                owner_a.clone(),
            )
            .await
            .expect("search literal %");
        assert_eq!(found["total"], 1);
        let not_found = router
            .call_query(
                "compose.search",
                json!({ "q": "MyX100", "limit": 10, "offset": 0 }),
                owner_a.clone(),
            )
            .await
            .expect("search escaped _");
        assert_eq!(not_found["total"], 0);

        // 6. Non-blocking deploy & redeploy enqueue onto DeploymentQueue
        let dep_res = tokio::time::timeout(
            Duration::from_secs(3),
            router.call_mutation(
                "compose.deploy",
                json!({ "composeId": cmp_id, "title": "First deploy" }),
                owner_a.clone(),
            ),
        )
        .await
        .expect("deploy must not block")
        .expect("compose.deploy");
        assert_eq!(dep_res["success"], true);
        started.notified().await;

        let redep_res = tokio::time::timeout(
            Duration::from_secs(3),
            router.call_mutation(
                "compose.redeploy",
                json!({ "composeId": cmp_id, "title": "Rebuild" }),
                owner_a.clone(),
            ),
        )
        .await
        .expect("redeploy must not block")
        .expect("compose.redeploy");
        assert_eq!(redep_res["success"], true);

        let dep_count: i64 =
            sqlx::query_scalar(r#"SELECT COUNT(*) FROM "deployment" WHERE "composeId" = $1"#)
                .bind(&cmp_id)
                .fetch_one(&pool)
                .await
                .expect("count deployments");
        assert_eq!(dep_count, 2);

        // 7. saveEnvironment encrypts env
        let saved_env = router
            .call_mutation(
                "compose.saveEnvironment",
                json!({ "composeId": cmp_id, "env": "API_KEY=NEW_SECRET_777", "createEnvFile": true }),
                owner_a.clone(),
            )
            .await
            .expect("saveEnvironment");
        assert_eq!(saved_env, true);
        let raw_env2: String = sqlx::query_scalar(r#"SELECT "env" FROM "compose" WHERE "composeId" = $1"#)
            .bind(&cmp_id)
            .fetch_one(&pool)
            .await
            .expect("raw env 2");
        assert!(raw_env2.starts_with("enc:v1:"));
        assert!(!raw_env2.contains("NEW_SECRET_777"));

        // 8. randomizeCompose, isolatedDeployment, getDefaultCommand, getConvertedCompose, refreshToken
        let randomized = router
            .call_mutation(
                "compose.randomizeCompose",
                json!({ "composeId": cmp_id, "suffix": "abc123" }),
                owner_a.clone(),
            )
            .await
            .expect("randomizeCompose");
        assert!(randomized.is_string());

        let isolated = router
            .call_mutation(
                "compose.isolatedDeployment",
                json!({ "composeId": cmp_id, "suffix": "iso99" }),
                owner_a.clone(),
            )
            .await
            .expect("isolatedDeployment");
        assert!(isolated.is_string());

        let def_cmd = router
            .call_query(
                "compose.getDefaultCommand",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("getDefaultCommand");
        assert!(def_cmd.as_str().unwrap_or("").starts_with("docker "));

        let conv = router
            .call_query(
                "compose.getConvertedCompose",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("getConvertedCompose");
        assert!(conv.as_str().unwrap_or("").contains("services:"));

        let refreshed = router
            .call_mutation(
                "compose.refreshToken",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("refreshToken");
        assert_eq!(refreshed, true);

        // 9. processTemplate, previewTemplate, import, templates, getTags
        let tpl_payload = base64::engine::general_purpose::STANDARD.encode(
            serde_json::to_vec(&json!({
                "compose": "services:\n  app:\n    image: alpine\n",
                "config": "[variables]\nFOO = \"bar\"\n"
            }))
            .expect("encode"),
        );
        let processed = router
            .call_mutation(
                "compose.processTemplate",
                json!({ "composeId": cmp_id, "base64": tpl_payload }),
                owner_a.clone(),
            )
            .await
            .expect("processTemplate");
        assert!(processed["compose"].as_str().unwrap_or("").contains("alpine"));

        let preview = router
            .call_mutation(
                "compose.previewTemplate",
                json!({ "appName": "preview-app", "base64": tpl_payload }),
                owner_a.clone(),
            )
            .await
            .expect("previewTemplate");
        assert!(preview["compose"].as_str().unwrap_or("").contains("alpine"));

        let imported = router
            .call_mutation(
                "compose.import",
                json!({ "composeId": cmp_id, "base64": tpl_payload }),
                owner_a.clone(),
            )
            .await
            .expect("import");
        assert_eq!(imported["success"], true);

        let templates = router
            .call_query("compose.templates", json!({}), owner_a.clone())
            .await
            .unwrap_err();
        assert_eq!(templates.0, "NOT_IMPLEMENTED");

        let tags = router
            .call_query("compose.getTags", json!({}), owner_a.clone())
            .await
            .unwrap_err();
        assert_eq!(tags.0, "NOT_IMPLEMENTED");

        let dep_tpl = router
            .call_mutation(
                "compose.deployTemplate",
                json!({ "environmentId": env_a1, "id": "nginx" }),
                owner_a.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(dep_tpl.0, "NOT_IMPLEMENTED");

        // Regression: absolute/traversal composePath rejected in update and loadServices
        for bad_path in ["/etc/passwd", "a/../../etc/passwd", "a/%2e%2e/b", "a\\b"] {
            let err = router
                .call_mutation(
                    "compose.update",
                    json!({ "composeId": cmp_id, "composePath": bad_path }),
                    owner_a.clone(),
                )
                .await
                .unwrap_err();
            assert_eq!(err.0, "BAD_REQUEST", "expected BAD_REQUEST for composePath={bad_path}");
        }
        sqlx::query(
            r#"UPDATE "compose" SET "composeFile" = '', "composePath" = '/etc/passwd' WHERE "composeId" = $1"#,
        )
        .bind(&cmp_id)
        .execute(&pool)
        .await
        .expect("set bad composePath");
        let load_bad_path = router
            .call_query(
                "compose.loadServices",
                json!({ "composeId": cmp_id, "type": "fetch" }),
                owner_a.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(load_bad_path.0, "BAD_REQUEST");
        sqlx::query(
            r#"UPDATE "compose" SET "composePath" = './docker-compose.yml' WHERE "composeId" = $1"#,
        )
        .bind(&cmp_id)
        .execute(&pool)
        .await
        .expect("restore composePath");

        // Regression: leading '-' containerId rejected in readLogs
        let bad_flag_cid = router
            .call_query(
                "compose.readLogs",
                json!({ "composeId": cmp_id, "containerId": "--help", "since": "all" }),
                owner_a.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_flag_cid.0, "BAD_REQUEST");

        // Regression: envVars:read gate on compose.one (member with accesedServices + service:read)
        sqlx::query(
            r#"UPDATE "member" SET "accesedServices" = ARRAY[$1]::text[] WHERE "id" = 'm-cmp-m'"#,
        )
        .bind(&cmp_id)
        .execute(&pool)
        .await
        .expect("grant member compose access");
        let member_one = router
            .call_query("compose.one", json!({ "composeId": cmp_id }), member_a.clone())
            .await
            .expect("member with service:read can read compose.one");
        assert_eq!(member_one["composeId"], cmp_id);
        // OSS member role has envVars:read in resolve_oss_permissions (context.rs);
        // any role lacking envVars:read receives redacted env via Some/None cipher gate.
        assert_eq!(member_one["env"].as_str(), Some("FOO=bar"));

        // 10. readLogs input validation (safe strip_suffix on multi-byte UTF-8)
        let bad_since = router
            .call_query(
                "compose.readLogs",
                json!({ "composeId": cmp_id, "containerId": "abc123", "since": "é" }),
                owner_a.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_since.0, "BAD_REQUEST");

        let bad_container = router
            .call_query(
                "compose.readLogs",
                json!({ "composeId": cmp_id, "containerId": "abc;rm -rf /", "since": "all" }),
                owner_a.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_container.0, "BAD_REQUEST");

        // 11. move, disconnectGitProvider, cancelDeployment, cleanQueues, clearDeployments
        let moved = router
            .call_mutation(
                "compose.move",
                json!({ "composeId": cmp_id, "targetEnvironmentId": env_a2 }),
                owner_a.clone(),
            )
            .await
            .expect("move");
        assert_eq!(moved["environmentId"], env_a2);

        let disc = router
            .call_mutation(
                "compose.disconnectGitProvider",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("disconnectGitProvider");
        assert_eq!(disc, true);

        let cancelled = router
            .call_mutation(
                "compose.cancelDeployment",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("cancelDeployment");
        assert_eq!(cancelled["success"], true);

        let cleaned = router
            .call_mutation(
                "compose.cleanQueues",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("cleanQueues");
        assert_eq!(cleaned["success"], true);

        let cleared = router
            .call_mutation(
                "compose.clearDeployments",
                json!({ "composeId": cmp_id }),
                owner_a.clone(),
            )
            .await
            .expect("clearDeployments");
        assert_eq!(cleared, true);

        // 12. Decrypt failure fails closed with redacted error (never leaks enc:v1:)
        sqlx::query(r#"UPDATE "compose" SET "env" = 'enc:v1:corrupted-ciphertext-data' WHERE "composeId" = $1"#)
            .bind(&cmp_id)
            .execute(&pool)
            .await
            .expect("corrupt env");
        let err = router
            .call_query("compose.one", json!({ "composeId": cmp_id }), owner_a.clone())
            .await
            .unwrap_err();
        assert_eq!(err.0, "INTERNAL_SERVER_ERROR");
        assert!(!err.1.contains("enc:v1:"), "must not leak ciphertext: {}", err.1);

        // 13. delete requires sensitive verification session, then removes compose row
        sqlx::query(
            r#"INSERT INTO "session" (
                "id", "expires_at", "token", "created_at", "updated_at",
                "user_id", "active_organization_id", "sensitive_verified_at"
            ) VALUES ($1, $2, $3, $4, $4, $5, $6, $4)"#,
        )
        .bind(format!("sess-{user_a}"))
        .bind((now + chrono::Duration::hours(1)).naive_utc())
        .bind("tok-cmp-session-a")
        .bind(now.naive_utc())
        .bind(user_a)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("insert verified session");

        let deleted = router
            .call_mutation(
                "compose.delete",
                json!({ "composeId": cmp_id, "deleteVolumes": false }),
                owner_a.clone(),
            )
            .await
            .expect("delete");
        assert_eq!(deleted["composeId"], cmp_id);

        let gone = router
            .call_query("compose.one", json!({ "composeId": cmp_id }), owner_a)
            .await
            .unwrap_err();
        assert_eq!(gone.0, "NOT_FOUND");

        release.notify_waiters();
        queue.close().await;
    }
}
