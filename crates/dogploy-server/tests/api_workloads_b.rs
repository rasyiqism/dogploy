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
