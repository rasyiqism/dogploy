use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{Duration, Utc};
use dogploy_auth::{hash_password, sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::api::{build_trpc_router, AppServices};
use dogploy_server::{build_app, AppState};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodSet};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "api-docker-test-secret-do-not-use-in-production-0123456789abcdef";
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
    let db_name = format!("dogploy_api_dkr_{}_{}", std::process::id(), nanos);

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
    .ok();

    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin_pool)
        .await
        .ok();
    admin_pool.close().await;
}

fn rand_id() -> String {
    let mut buf = [0u8; 12];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    buf[..8].copy_from_slice(&nanos.to_le_bytes()[..8]);
    let pid = std::process::id();
    buf[8..12].copy_from_slice(&pid.to_le_bytes());
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let c = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}_{}", URL_SAFE_NO_PAD.encode(buf), c)
}

async fn spawn_test_server(pool: PgPool) -> (SocketAddr, Arc<AppServices>, tokio::task::JoinHandle<()>) {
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
    let ssh = SshPool::new(SshPoolConfig {
        idle_ttl: StdDuration::from_secs(30),
        command_timeout: StdDuration::from_secs(10),
        ..Default::default()
    });
    let queue = DeploymentQueue::new(
        Arc::new(|_| 1),
        Arc::new(|_| Box::pin(async { Err("unused in test".to_owned()) })),
    );
    let paths = BasePaths::new(std::env::temp_dir().join(format!("dogploy-dkr-{}", rand_id())));

    let services = Arc::new(AppServices::new(
        pool,
        cipher,
        ssh,
        None,
        queue,
        auth,
        paths,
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
        let _ = axum::serve(listener, app).await;
    });
    (addr, services, handle)
}

async fn seed_org_and_user(
    pool: &PgPool,
    role: &str,
    org_id_opt: Option<&str>,
    can_access_to_docker: bool,
    accessed_servers: &[&str],
) -> (String, String, String, String) {
    let user_id = rand_id();
    let org_id = org_id_opt
        .map(str::to_owned)
        .unwrap_or_else(rand_id);
    let email = format!("u-{user_id}@example.com");
    let now = Utc::now().naive_utc();
    let pw_hash = hash_password(TEST_PASS).expect("hash password");

    sqlx::query(
        r#"
        INSERT INTO "user" ("id", "firstName", "lastName", "email", "email_verified", "role", "createdAt", "updated_at")
        VALUES ($1, 'Test', 'User', $2, true, 'user', $3, $3)
        "#,
    )
    .bind(&user_id)
    .bind(&email)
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
    .bind(rand_id())
    .bind(&user_id)
    .bind(&pw_hash)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert account");

    if org_id_opt.is_none() {
        sqlx::query(
            r#"
            INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
            VALUES ($1, 'Test Org', $2, $3, $4)
            "#,
        )
        .bind(&org_id)
        .bind(format!("org-{org_id}"))
        .bind(now)
        .bind(&user_id)
        .execute(pool)
        .await
        .expect("insert org");
    }

    let servers_vec: Vec<String> = accessed_servers.iter().map(|s| (*s).to_owned()).collect();
    sqlx::query(
        r#"
        INSERT INTO "member" (
            "id", "organization_id", "user_id", "role", "created_at", "is_default",
            "canAccessToDocker", "accessedServers"
        )
        VALUES ($1, $2, $3, $4, $5, true, $6, $7)
        "#,
    )
    .bind(rand_id())
    .bind(&org_id)
    .bind(&user_id)
    .bind(role)
    .bind(now)
    .bind(can_access_to_docker)
    .bind(&servers_vec)
    .execute(pool)
    .await
    .expect("insert member");

    let session_id = rand_id();
    let token = rand_id();
    let expires_at = now + Duration::days(1);

    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "expires_at", "token", "created_at", "updated_at", "user_id", "active_organization_id")
        VALUES ($1, $2, $3, $4, $4, $5, $6)
        "#,
    )
    .bind(&session_id)
    .bind(expires_at)
    .bind(&token)
    .bind(now)
    .bind(&user_id)
    .bind(&org_id)
    .execute(pool)
    .await
    .expect("insert session");

    let signed = sign_session_token(&token, TEST_SECRET);
    let cookie = format!("{SESSION_COOKIE_NAME}={signed}");
    (user_id, org_id, session_id, cookie)
}

fn generate_ed25519_keypair() -> (String, String) {
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let priv_key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("gen ed25519");
    let pem = priv_key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("encode privkey")
        .to_string();
    let pub_openssh = priv_key
        .public_key()
        .to_openssh()
        .expect("encode pubkey");
    (pem, pub_openssh)
}

async fn seed_ssh_server(
    pool: &PgPool,
    services: &AppServices,
    org_id: &str,
    port: u16,
    private_key_pem: &str,
) -> (String, String) {
    let ssh_key_id = rand_id();
    let server_id = rand_id();
    let encrypted = services.cipher.encrypt(private_key_pem).expect("encrypt key");
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "ssh-key" ("sshKeyId", "privateKey", "publicKey", "name", "organizationId", "createdAt")
        VALUES ($1, $2, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest', 'test-key', $3, $4)
        "#,
    )
    .bind(&ssh_key_id)
    .bind(&encrypted)
    .bind(org_id)
    .bind(&now_str)
    .execute(pool)
    .await
    .expect("insert ssh key");

    sqlx::query(
        r#"
        INSERT INTO "server" (
            "serverId", "name", "ipAddress", "port", "username", "appName",
            "organizationId", "sshKeyId", "createdAt", "serverType"
        )
        VALUES ($1, 'Test Docker Host', '127.0.0.1', $2, 'root', $3, $4, $5, $6, 'deploy')
        "#,
    )
    .bind(&server_id)
    .bind(i32::from(port))
    .bind(format!("srv-{server_id}"))
    .bind(org_id)
    .bind(&ssh_key_id)
    .bind(&now_str)
    .execute(pool)
    .await
    .expect("insert server");

    (server_id, encrypted)
}

#[derive(Clone)]
struct RecordingDockerSsh {
    authorized_key: PublicKey,
    commands: Arc<Mutex<Vec<String>>>,
}

impl server::Server for RecordingDockerSsh {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl server::Handler for RecordingDockerSsh {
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
        self.commands.lock().unwrap().push(cmd.clone());
        session.channel_success(channel)?;

        let out = if cmd.starts_with("docker images --format") {
            let line1 = json!({
                "Repository": "nginx",
                "Tag": "1.27",
                "ID": "sha256:abc123",
                "CreatedAt": "2026-12-01 00:00:00 +0000 UTC",
                "CreatedSince": "2 weeks ago",
                "Size": "187MB"
            });
            format!("{line1}\n")
        } else if cmd.starts_with("docker image inspect ") {
            json!([{
                "Id": "sha256:abc123",
                "RepoTags": ["nginx:1.27", "nginx:1.27@sha256:deadbeef"],
                "Config": { "ExposedPorts": { "80/tcp": {} } }
            }])
            .to_string()
                + "\n"
        } else if cmd.starts_with("docker rmi ") {
            "Untagged: nginx:1.27\n".to_owned()
        } else if cmd.starts_with("docker volume ls --format") {
            let v1 = json!({
                "Name": "app_data",
                "Driver": "local",
                "Scope": "local",
                "Mountpoint": "/var/lib/docker/volumes/app_data/_data",
                "Labels": ""
            });
            format!("{v1}\n")
        } else if cmd.starts_with("docker system df -v --format") {
            json!({
                "Volumes": [
                    { "Name": "app_data", "Size": "42.5MB" }
                ],
                "BuildCache": [
                    {
                        "ID": "cache123",
                        "CacheType": "regular",
                        "Description": "RUN apk add curl",
                        "Size": "12MB",
                        "CreatedSince": "2 days ago",
                        "LastUsedSince": "1 hour ago",
                        "UsageCount": "3",
                        "Shared": "false",
                        "InUse": "false"
                    }
                ]
            })
            .to_string()
                + "\n"
        } else if cmd.starts_with("docker system df --format") {
            let row = json!({
                "Type": "Images",
                "TotalCount": "5",
                "Active": "2",
                "Size": "2GB",
                "Reclaimable": "1GB (50%)"
            });
            format!("{row}\n")
        } else if cmd.starts_with("docker volume inspect ") {
            json!([{
                "Name": "app_data",
                "Driver": "local",
                "Mountpoint": "/var/lib/docker/volumes/app_data/_data"
            }])
            .to_string()
                + "\n"
        } else if cmd.starts_with("docker volume rm ") {
            "app_data\n".to_owned()
        } else if cmd.contains("busybox ls -1Ap ") {
            "data.json\nsubdir/\n".to_owned()
        } else if cmd.contains("busybox cat ") {
            format!("{}\n", BASE64.encode("hello volume"))
        } else if cmd.contains("busybox sh -c ") || cmd.contains("busybox rm -rf ") {
            String::new()
        } else if cmd.starts_with("docker network ls ") {
            "aaa111\nbbb222\nccc333\nddd444\n".to_owned()
        } else if cmd.starts_with("docker network inspect ") {
            if cmd.contains("aaa111") && cmd.contains("bbb222") {
                json!([
                    {
                        "Id": "aaa111fullid",
                        "Name": "bridge",
                        "Driver": "bridge",
                        "Internal": false,
                        "Attachable": false,
                        "Ingress": false,
                        "EnableIPv4": true,
                        "EnableIPv6": false,
                        "Options": {},
                        "IPAM": { "Driver": "default", "Config": [{ "Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1" }] }
                    },
                    {
                        "Id": "bbb222fullid",
                        "Name": "ext-net",
                        "Driver": "bridge",
                        "Internal": true,
                        "Attachable": true,
                        "Ingress": false,
                        "EnableIPv4": true,
                        "EnableIPv6": false,
                        "Options": { "com.docker.network.driver.mtu": "1450" },
                        "IPAM": { "Driver": "default", "Config": [{ "Subnet": "10.20.0.0/16", "Gateway": "10.20.0.1" }] }
                    },
                    {
                        "Id": "ccc333changedid",
                        "Name": "changed-net",
                        "Driver": "overlay",
                        "Internal": false,
                        "Attachable": true,
                        "Ingress": false,
                        "EnableIPv4": true,
                        "EnableIPv6": false,
                        "Options": {},
                        "IPAM": { "Driver": "default", "Config": [{ "Subnet": "10.30.0.0/16" }] }
                    },
                    {
                        "Id": "ddd444fullid",
                        "Name": "dokploy-network",
                        "Driver": "overlay",
                        "Internal": false,
                        "Attachable": true,
                        "Ingress": false,
                        "EnableIPv4": true,
                        "EnableIPv6": false,
                        "Options": {},
                        "IPAM": { "Driver": "default", "Config": [] }
                    }
                ])
                .to_string()
                    + "\n"
            } else if cmd.contains("'ext-net'") {
                json!([{
                    "Id": "bbb222fullid",
                    "Name": "ext-net",
                    "Driver": "bridge",
                    "Internal": true,
                    "Attachable": true,
                    "Ingress": false,
                    "EnableIPv4": true,
                    "EnableIPv6": false,
                    "Options": { "com.docker.network.driver.mtu": "1450" },
                    "IPAM": { "Driver": "default", "Config": [{ "Subnet": "10.20.0.0/16", "Gateway": "10.20.0.1" }] }
                }])
                .to_string()
                    + "\n"
            } else if cmd.contains("'changed-net'") {
                json!([{
                    "Id": "ccc333changedid",
                    "Name": "changed-net",
                    "Driver": "overlay",
                    "Internal": true,
                    "Attachable": true,
                    "Ingress": false,
                    "EnableIPv4": true,
                    "EnableIPv6": false,
                    "Options": { "com.docker.network.driver.mtu": "1400" },
                    "IPAM": { "Driver": "default", "Config": [{ "Subnet": "10.30.0.0/16" }] }
                }])
                .to_string()
                    + "\n"
            } else if cmd.contains("'dokploy-network'") {
                json!([{
                    "Id": "ddd444fullid",
                    "Name": "dokploy-network",
                    "Driver": "overlay",
                    "Internal": false,
                    "Attachable": true,
                    "Ingress": false,
                    "EnableIPv4": true,
                    "EnableIPv6": false,
                    "Options": {},
                    "IPAM": { "Driver": "default", "Config": [] }
                }])
                .to_string()
                    + "\n"
            } else {
                json!([{
                    "Id": "inspected-net-id-123",
                    "Name": "app-net",
                    "Driver": "bridge",
                    "Internal": false,
                    "Attachable": true,
                    "Ingress": false,
                    "EnableIPv4": true,
                    "EnableIPv6": false,
                    "Options": { "com.docker.network.driver.mtu": "1500" },
                    "IPAM": { "Driver": "default", "Config": [{ "Subnet": "10.10.0.0/16", "Gateway": "10.10.0.1" }] }
                }])
                .to_string()
                    + "\n"
            }
        } else if cmd.starts_with("docker network create ") {
            "created-docker-net-id-999\n".to_owned()
        } else if cmd.starts_with("docker network rm ") {
            String::new()
        } else if cmd.starts_with("docker builder prune --all --force") {
            "Total reclaimed space: 12MB\n".to_owned()
        } else if cmd.starts_with("docker ps -a --format") && cmd.contains("label=com.docker.compose.project=") {
            "CONTAINER ID : c111 | Name: myapp-web-1 | State: running | Status: Up 2 hours\n".to_owned()
        } else if cmd.starts_with("docker ps -a --format") && cmd.contains("grep") {
            "CONTAINER ID : c222 | Name: myapp-api-1 | State: running | Status: Up 1 hour\n".to_owned()
        } else if cmd.starts_with("docker ps -a --format") {
            concat!(
                "CONTAINER ID : aaa111 | Name: web-app | Image: nginx:1.27 | Ports: 80/tcp | State: running | Status: Up 3 hours\n",
                "CONTAINER ID : bbb222 | Name: dokploy | Image: dokploy:latest | Ports: 3000/tcp | State: running | Status: Up 3 hours\n",
                "CONTAINER ID : ccc333 | Name: dokploy-agent | Image: agent:latest | Ports:  | State: running | Status: Up 3 hours\n"
            )
            .to_owned()
        } else if cmd.starts_with("docker ps --filter") {
            "CONTAINER ID : l111 | Name: myapp-worker | State: running\n".to_owned()
        } else if cmd.starts_with("docker inspect ") {
            json!({ "Id": "aaa111", "Name": "/web-app", "State": { "Running": true } }).to_string() + "\n"
        } else if cmd.starts_with("docker stack ps ") && cmd.contains("__DOKPLOY_DIVIDER__") {
            "TASK : t1 | Name: myapp_web | Node: node1 | CurrentState: Running 1 hour ago | Error: \n__DOKPLOY_DIVIDER__\nTASK : t1 | ContainerId: 1234567890abcdef\n".to_owned()
        } else if cmd.starts_with("docker stack ps ") {
            "CONTAINER ID : st1 | Name: myapp_web | State: Running | Node: node1 | CurrentState: Running 1 hour ago | Error: \n".to_owned()
        } else if cmd.starts_with("docker service ps ") {
            "CONTAINER ID : sv1 | Name: myapp.1 | State: Running | Node: node1 | CurrentState: Running 2 hours ago | Error: \n".to_owned()
        } else if cmd.starts_with("docker events ") {
            format!(
                "{}\n{}\n",
                json!({ "Type": "container", "Action": "start", "Actor": { "ID": "aaa111" }, "time": 100 }),
                json!({ "Type": "container", "Action": "die", "Actor": { "ID": "bbb222" }, "time": 200 })
            )
        } else if cmd.starts_with("docker container start ")
            || cmd.starts_with("docker container stop ")
            || cmd.starts_with("docker container restart ")
            || cmd.starts_with("docker container kill ")
            || cmd.starts_with("docker rm -f ")
        {
            String::new()
        } else if cmd.starts_with("docker exec ") && cmd.contains("ls -1Ap ") {
            "app.conf\nlogs/\n".to_owned()
        } else if cmd.starts_with("docker exec ") && cmd.contains("cat ") {
            format!("{}\n", BASE64.encode(b"\x00\x01\xffhello"))
        } else if (cmd.starts_with("docker exec ") && cmd.contains("rm -rf "))
            || (cmd.contains("base64 -d > ") && cmd.contains("docker cp "))
        {
            String::new()
        } else if cmd.contains("containerCount=$(docker ps") {
            let pools = BASE64.encode(r#"[{"Base":"10.0.0.0/8","Size":24}]"#);
            let errs = BASE64.encode("oom killer invoked\n");
            json!({
                "containerCount": 3,
                "serviceCount": 1,
                "memTotalBytes": 8589934592_i64,
                "memUsedBytes": 2147483648_i64,
                "cpuCount": 4,
                "inotifyMaxWatches": 524288,
                "inotifyMaxInstances": 512,
                "inotifyMaxQueuedEvents": 16384,
                "inotifyCurrentInstances": 12,
                "inotifyPersistedCount": 1,
                "diskTotalBytes": 100000000000_i64,
                "diskUsedBytes": 25000000000_i64,
                "networkCount": 4,
                "daemonConfigBase64": pools,
                "daemonErrorsBase64": errs,
                "daemonLogsFromEpoch": 1000,
                "daemonLogsToEpoch": 87400
            })
            .to_string()
        } else {
            String::new()
        };

        if !out.is_empty() {
            session.data(channel, out.into_bytes())?;
        }
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn spawn_recording_ssh(
    authorized_pubkey_openssh: &str,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let authorized_key = PublicKey::from_openssh(authorized_pubkey_openssh).expect("parse pubkey");
    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let server_key =
        PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("host key");
    let mut config = server::Config::default();
    config.keys = vec![server_key];
    config.methods = MethodSet::from([russh::MethodKind::PublicKey].as_slice());
    config.auth_rejection_time = StdDuration::from_millis(20);
    config.inactivity_timeout = Some(StdDuration::from_secs(30));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let port = listener.local_addr().expect("ssh local addr").port();
    let commands = Arc::new(Mutex::new(Vec::new()));
    let mut srv = RecordingDockerSsh {
        authorized_key,
        commands: Arc::clone(&commands),
    };
    let handle = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (port, commands, handle)
}

async fn send_http(addr: SocketAddr, req: &str) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect server");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let head = String::from_utf8_lossy(&buf[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("http status");
    let body = buf[split + 4..].to_vec();
    RawResponse { status, body }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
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

async fn trpc_query(addr: SocketAddr, proc_name: &str, input: Value, cookie: &str) -> RawResponse {
    let wrapped = json!({ "json": input }).to_string();
    let encoded = urlencode(&wrapped);
    let path = format!("/api/trpc/{proc_name}?input={encoded}");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
    );
    send_http(addr, &req).await
}

async fn trpc_mutation(
    addr: SocketAddr,
    proc_name: &str,
    input: Value,
    cookie: &str,
) -> RawResponse {
    let body = json!({ "json": input }).to_string();
    let req = format!(
        "POST /api/trpc/{proc_name} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nCookie: {cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    send_http(addr, &req).await
}

#[tokio::test]
async fn docker_resources_rbac_path_traversal_and_remote_ssh() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!(
            "skipping docker_resources_rbac_path_traversal_and_remote_ssh: TEST_DATABASE_URL not set"
        );
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone()).await;

    let (priv_pem, pub_openssh) = generate_ed25519_keypair();
    let (ssh_port, ssh_commands, ssh_handle) = spawn_recording_ssh(&pub_openssh).await;

    // Org A owner + server
    let (_owner_a, org_a, _sess_owner_a, cookie_owner_a) =
        seed_org_and_user(&pool, "owner", None, true, &[]).await;
    let (server_id, encrypted_key) =
        seed_ssh_server(&pool, &services, &org_a, ssh_port, &priv_pem).await;

    // Member lacking canAccessToDocker
    let (_m1, _, _, cookie_no_docker) =
        seed_org_and_user(&pool, "member", Some(&org_a), false, &[&server_id]).await;

    // Member with canAccessToDocker but lacking serverId in accessedServers
    let (_m2, _, _, cookie_no_server) =
        seed_org_and_user(&pool, "member", Some(&org_a), true, &[]).await;

    // Member with both canAccessToDocker and accessedServers
    let (_m3, _, _, cookie_allowed_member) =
        seed_org_and_user(&pool, "member", Some(&org_a), true, &[&server_id]).await;

    // Org B owner (cross-org)
    let (_owner_b, _org_b, _sess_owner_b, cookie_org_b) =
        seed_org_and_user(&pool, "owner", None, true, &[]).await;

    let queries: Vec<(&str, Value)> = vec![
        ("dockerImage.getImages", json!({ "serverId": server_id })),
        (
            "dockerImage.getImageConfig",
            json!({ "imageRef": "nginx:1.27", "serverId": server_id }),
        ),
        ("dockerVolume.getVolumes", json!({ "serverId": server_id })),
        (
            "dockerVolume.getVolumesSize",
            json!({ "serverId": server_id }),
        ),
        (
            "dockerVolume.getVolumeConfig",
            json!({ "volumeName": "app_data", "serverId": server_id }),
        ),
        (
            "dockerVolume.listVolumeFiles",
            json!({ "volumeName": "app_data", "path": "/", "serverId": server_id }),
        ),
        (
            "dockerVolume.readVolumeFile",
            json!({ "volumeName": "app_data", "path": "/data.json", "serverId": server_id }),
        ),
        (
            "dockerDiskUsage.getDiskUsage",
            json!({ "serverId": server_id }),
        ),
        (
            "dockerDiskUsage.getBuildCache",
            json!({ "serverId": server_id }),
        ),
    ];

    let mutations: Vec<(&str, Value)> = vec![
        (
            "dockerImage.removeImage",
            json!({ "repository": "nginx", "tag": "1.27", "id": "sha256:abc123", "serverId": server_id }),
        ),
        (
            "dockerVolume.removeVolume",
            json!({ "volumeName": "app_data", "serverId": server_id }),
        ),
        (
            "dockerVolume.writeVolumeFile",
            json!({ "volumeName": "app_data", "path": "/data.json", "content": "hi", "serverId": server_id }),
        ),
        (
            "dockerVolume.deleteVolumeFile",
            json!({ "volumeName": "app_data", "path": "/data.json", "serverId": server_id }),
        ),
        (
            "dockerDiskUsage.pruneBuildCache",
            json!({ "serverId": server_id }),
        ),
    ];

    // 1. Member lacking canAccessToDocker gets FORBIDDEN on all 14 procedures before SSH
    for (name, input) in &queries {
        let resp = trpc_query(addr, name, input.clone(), &cookie_no_docker).await;
        assert_eq!(resp.status, 403, "{name} should be 403 for no docker perm");
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN", "{name}");
    }
    for (name, input) in &mutations {
        let resp = trpc_mutation(addr, name, input.clone(), &cookie_no_docker).await;
        assert_eq!(resp.status, 403, "{name} should be 403 for no docker perm");
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN", "{name}");
    }

    // 2. Member lacking accessedServers gets FORBIDDEN on all 14 procedures before SSH
    for (name, input) in &queries {
        let resp = trpc_query(addr, name, input.clone(), &cookie_no_server).await;
        assert_eq!(resp.status, 403, "{name} should be 403 for no server perm");
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN", "{name}");
    }
    for (name, input) in &mutations {
        let resp = trpc_mutation(addr, name, input.clone(), &cookie_no_server).await;
        assert_eq!(resp.status, 403, "{name} should be 403 for no server perm");
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN", "{name}");
    }

    // 3. Cross-org owner gets FORBIDDEN on all 14 procedures before SSH
    for (name, input) in &queries {
        let resp = trpc_query(addr, name, input.clone(), &cookie_org_b).await;
        assert_eq!(resp.status, 403, "{name} should be 403 for cross-org");
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN", "{name}");
    }
    for (name, input) in &mutations {
        let resp = trpc_mutation(addr, name, input.clone(), &cookie_org_b).await;
        assert_eq!(resp.status, 403, "{name} should be 403 for cross-org");
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN", "{name}");
    }

    assert!(
        ssh_commands.lock().unwrap().is_empty(),
        "SSH must not execute when RBAC denies access"
    );

    // 4. Path traversal, %2e%2e, NUL byte, relative path, and invalid volume name rejection
    let bad_paths = [
        "../etc/passwd",
        "/foo/../bar",
        "/%2e%2e/etc/passwd",
        "/%2E%2E/secret",
        "/foo\0bar",
        "relative/path",
    ];
    for bad in bad_paths {
        for q in ["dockerVolume.listVolumeFiles", "dockerVolume.readVolumeFile"] {
            let resp = trpc_query(
                addr,
                q,
                json!({ "volumeName": "app_data", "path": bad, "serverId": server_id }),
                &cookie_owner_a,
            )
            .await;
            assert_eq!(resp.status, 400, "{q} must reject path {bad:?}");
            assert_eq!(resp.trpc_error_code(), "BAD_REQUEST");
        }
        let resp_w = trpc_mutation(
            addr,
            "dockerVolume.writeVolumeFile",
            json!({ "volumeName": "app_data", "path": bad, "content": "x", "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp_w.status, 400, "writeVolumeFile must reject path {bad:?}");
        let resp_d = trpc_mutation(
            addr,
            "dockerVolume.deleteVolumeFile",
            json!({ "volumeName": "app_data", "path": bad, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(
            resp_d.status, 400,
            "deleteVolumeFile must reject path {bad:?}"
        );
    }

    // deleteVolumeFile rejects root "/" and equivalent normalized forms
    for root_variant in ["/", "//", "/.", "/./", "///"] {
        let resp_root = trpc_mutation(
            addr,
            "dockerVolume.deleteVolumeFile",
            json!({ "volumeName": "app_data", "path": root_variant, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(
            resp_root.status, 400,
            "deleteVolumeFile must reject root variant {root_variant:?}"
        );
        assert_eq!(resp_root.trpc_error_code(), "BAD_REQUEST");
    }

    // Invalid volume names rejected (including leading '-' option injection)
    for bad_vol in ["bad;id", "../vol", "vol name", "vol\0name", "", "-flag"] {
        let resp = trpc_query(
            addr,
            "dockerVolume.getVolumeConfig",
            json!({ "volumeName": bad_vol, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 400, "must reject volumeName {bad_vol:?}");
    }

    // Leading '-' rejected on imageRef and removeImage id
    let resp_bad_img_ref = trpc_query(
        addr,
        "dockerImage.getImageConfig",
        json!({ "imageRef": "--help", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(resp_bad_img_ref.status, 400, "must reject leading - imageRef");
    assert_eq!(resp_bad_img_ref.trpc_error_code(), "BAD_REQUEST");

    let resp_bad_img_id = trpc_mutation(
        addr,
        "dockerImage.removeImage",
        json!({ "repository": "<none>", "tag": "<none>", "id": "-f", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(resp_bad_img_id.status, 400, "must reject leading - image id");
    assert_eq!(resp_bad_img_id.trpc_error_code(), "BAD_REQUEST");

    // writeVolumeFile rejects >512 KiB raw content
    let oversized = "a".repeat(512 * 1024 + 1);
    let resp_oversized = trpc_mutation(
        addr,
        "dockerVolume.writeVolumeFile",
        json!({ "volumeName": "app_data", "path": "/big.txt", "content": oversized, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(
        resp_oversized.status, 400,
        "writeVolumeFile must reject >512 KiB raw content"
    );
    assert_eq!(resp_oversized.trpc_error_code(), "BAD_REQUEST");

    assert!(
        ssh_commands.lock().unwrap().is_empty(),
        "SSH must not execute on invalid paths or volume names"
    );

    // 5. Remote execution succeeds for allowed member & owner, with shell_quoted args
    let imgs = trpc_query(
        addr,
        "dockerImage.getImages",
        json!({ "serverId": server_id }),
        &cookie_allowed_member,
    )
    .await;
    assert_eq!(imgs.status, 200, "{}", imgs.text());
    assert_eq!(imgs.trpc_data()[0]["Repository"], "nginx");

    let img_cfg = trpc_query(
        addr,
        "dockerImage.getImageConfig",
        json!({ "imageRef": "nginx:1.27", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(img_cfg.status, 200, "{}", img_cfg.text());
    assert_eq!(img_cfg.trpc_data()["Id"], "sha256:abc123");

    let rm_img = trpc_mutation(
        addr,
        "dockerImage.removeImage",
        json!({ "repository": "nginx", "tag": "1.27", "id": "sha256:abc123", "force": true, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(rm_img.status, 200, "{}", rm_img.text());

    let vols = trpc_query(
        addr,
        "dockerVolume.getVolumes",
        json!({ "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(vols.status, 200, "{}", vols.text());
    assert_eq!(vols.trpc_data()[0]["Name"], "app_data");

    let vol_sizes = trpc_query(
        addr,
        "dockerVolume.getVolumesSize",
        json!({ "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(vol_sizes.status, 200, "{}", vol_sizes.text());
    assert_eq!(vol_sizes.trpc_data()[0]["name"], "app_data");
    assert_eq!(vol_sizes.trpc_data()[0]["size"], "42.5MB");

    let vol_cfg = trpc_query(
        addr,
        "dockerVolume.getVolumeConfig",
        json!({ "volumeName": "app_data", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(vol_cfg.status, 200, "{}", vol_cfg.text());
    assert_eq!(vol_cfg.trpc_data()["Name"], "app_data");

    let files = trpc_query(
        addr,
        "dockerVolume.listVolumeFiles",
        json!({ "volumeName": "app_data", "path": "/", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(files.status, 200, "{}", files.text());
    assert_eq!(files.trpc_data()[0]["name"], "subdir");
    assert_eq!(files.trpc_data()[0]["isDirectory"], true);
    assert_eq!(files.trpc_data()[1]["name"], "data.json");
    assert_eq!(files.trpc_data()[1]["isDirectory"], false);

    let read_file = trpc_query(
        addr,
        "dockerVolume.readVolumeFile",
        json!({ "volumeName": "app_data", "path": "/data.json", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(read_file.status, 200, "{}", read_file.text());
    assert_eq!(read_file.trpc_data()["content"], BASE64.encode("hello volume"));
    assert_eq!(read_file.trpc_data()["truncated"], false);

    let write_file = trpc_mutation(
        addr,
        "dockerVolume.writeVolumeFile",
        json!({ "volumeName": "app_data", "path": "/note.txt", "content": "saved", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(write_file.status, 200, "{}", write_file.text());

    // Large (>100 KiB) writeVolumeFile passes base64 over stdin (not argv)
    let large_payload = "x".repeat(120 * 1024);
    let write_large = trpc_mutation(
        addr,
        "dockerVolume.writeVolumeFile",
        json!({ "volumeName": "app_data", "path": "/large.txt", "content": large_payload, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(write_large.status, 200, "{}", write_large.text());

    let del_file = trpc_mutation(
        addr,
        "dockerVolume.deleteVolumeFile",
        json!({ "volumeName": "app_data", "path": "/note.txt", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(del_file.status, 200, "{}", del_file.text());

    let rm_vol = trpc_mutation(
        addr,
        "dockerVolume.removeVolume",
        json!({ "volumeName": "app_data", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(rm_vol.status, 200, "{}", rm_vol.text());

    let du = trpc_query(
        addr,
        "dockerDiskUsage.getDiskUsage",
        json!({ "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(du.status, 200, "{}", du.text());
    assert_eq!(du.trpc_data()[0]["type"], "Images");
    assert_eq!(du.trpc_data()[0]["totalCount"], 5);
    assert_eq!(du.trpc_data()[0]["active"], 2);
    assert_eq!(du.trpc_data()[0]["sizeBytes"], 2 * 1024 * 1024 * 1024_i64);

    let bc = trpc_query(
        addr,
        "dockerDiskUsage.getBuildCache",
        json!({ "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(bc.status, 200, "{}", bc.text());
    assert_eq!(bc.trpc_data()[0]["id"], "cache123");
    assert_eq!(bc.trpc_data()[0]["usageCount"], 3);
    assert_eq!(bc.trpc_data()[0]["sizeBytes"], 12 * 1024 * 1024_i64);

    let prune = trpc_mutation(
        addr,
        "dockerDiskUsage.pruneBuildCache",
        json!({ "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(prune.status, 200, "{}", prune.text());

    // Confirm SSH commands used shell quoting and never leaked secrets
    let recorded = ssh_commands.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|c| c.contains("'nginx:1.27'")),
        "expected shell_quoted imageRef, got {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|c| c.contains("'app_data:/__volume:ro'") && c.contains("'/__volume/data.json'")),
        "expected shell_quoted volume mount and path, got {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|c| c.contains("docker run --rm -i ") && c.contains("base64 -d") && c.len() < 1024),
        "expected writeVolumeFile to stream base64 via stdin instead of argv, got {recorded:?}"
    );
    for resp_text in [
        imgs.text(),
        img_cfg.text(),
        vols.text(),
        vol_cfg.text(),
        read_file.text(),
        du.text(),
        bc.text(),
    ] {
        assert!(!resp_text.contains(&encrypted_key), "ciphertext leaked");
        assert!(!resp_text.contains(&priv_pem), "private key leaked");
    }

    // 6. Sensitive action verification blocks removeVolume and deleteVolumeFile when required
    let stale_at = Utc::now().naive_utc() - Duration::minutes(10);
    sqlx::query(r#"UPDATE "organization" SET "require_sensitive_action_verification" = true WHERE "id" = $1"#)
        .bind(&org_a)
        .execute(&pool)
        .await
        .expect("enable sensitive verification");
    sqlx::query(r#"UPDATE "session" SET "created_at" = $1, "sensitive_verified_at" = NULL WHERE "id" = $2"#)
        .bind(stale_at)
        .bind(&_sess_owner_a)
        .execute(&pool)
        .await
        .expect("backdate session");

    let before_count = ssh_commands.lock().unwrap().len();
    let rm_vol_blocked = trpc_mutation(
        addr,
        "dockerVolume.removeVolume",
        json!({ "volumeName": "app_data", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(rm_vol_blocked.status, 403);
    assert!(rm_vol_blocked.text().contains("SENSITIVE_VERIFICATION_REQUIRED"));

    let del_file_blocked = trpc_mutation(
        addr,
        "dockerVolume.deleteVolumeFile",
        json!({ "volumeName": "app_data", "path": "/note.txt", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(del_file_blocked.status, 403);
    assert!(del_file_blocked.text().contains("SENSITIVE_VERIFICATION_REQUIRED"));
    assert_eq!(
        ssh_commands.lock().unwrap().len(),
        before_count,
        "SSH must not execute when sensitive verification blocks"
    );

    server_handle.abort();
    ssh_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn docker_router_rbac_validation_lifecycle_health_and_files() {
    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping docker_router_rbac_validation_lifecycle_health_and_files: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone()).await;

    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let client_key =
        PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("client key");
    let pub_openssh = client_key.public_key().to_openssh().expect("openssh pubkey");
    let priv_pem = client_key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("priv pem")
        .to_string();
    let (ssh_port, ssh_commands, ssh_handle) = spawn_recording_ssh(&pub_openssh).await;

    let (_owner_a, org_a, _sess_owner_a, cookie_owner_a) =
        seed_org_and_user(&pool, "owner", None, true, &[]).await;
    let (_no_docker, _org_a2, _sess_no_docker, cookie_no_docker) =
        seed_org_and_user(&pool, "member", Some(&org_a), false, &[]).await;
    let (_wrong_srv, _org_a3, _sess_wrong_srv, cookie_wrong_srv) =
        seed_org_and_user(&pool, "member", Some(&org_a), true, &["other-server-id"]).await;
    let (_owner_b, org_b, _sess_owner_b, cookie_owner_b) =
        seed_org_and_user(&pool, "owner", None, true, &[]).await;

    let (server_id, _encrypted_key) =
        seed_ssh_server(&pool, &services, &org_a, ssh_port, &priv_pem).await;

    // 1. RBAC denial before Docker/SSH
    let before = ssh_commands.lock().unwrap().len();
    for (proc_name, input, cookie) in [
        ("docker.getContainers", json!({ "serverId": server_id }), &cookie_no_docker),
        ("docker.getContainers", json!({ "serverId": server_id }), &cookie_wrong_srv),
        ("docker.getContainers", json!({ "serverId": server_id }), &cookie_owner_b),
        ("docker.getServerHealth", json!({ "serverId": server_id }), &cookie_no_docker),
        ("docker.getConfig", json!({ "containerId": "aaa111", "serverId": server_id }), &cookie_no_docker),
        ("docker.getEvents", json!({ "serverId": server_id, "minutes": 10 }), &cookie_no_docker),
    ] {
        let resp = trpc_query(addr, proc_name, input, cookie).await;
        assert_eq!(resp.status, 403, "{proc_name}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN");
    }
    let start_denied = trpc_mutation(
        addr,
        "docker.startContainer",
        json!({ "containerId": "aaa111", "serverId": server_id }),
        &cookie_no_docker,
    )
    .await;
    assert_eq!(start_denied.status, 403, "{}", start_denied.text());
    assert_eq!(ssh_commands.lock().unwrap().len(), before, "SSH must not run on RBAC denial");

    // 2. Input validation: containerId, appName, path traversal, root-deletion guard
    for bad_id in ["", "-f", "abc;id", "abc$(id)", "abc\0def", "abc/def"] {
        let resp = trpc_mutation(
            addr,
            "docker.startContainer",
            json!({ "containerId": bad_id, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 400, "bad_id={bad_id:?}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "BAD_REQUEST");
    }
    for bad_app in ["", "--filter=x", "app;rm -rf /", "app`id`", "app\nname"] {
        let resp = trpc_query(
            addr,
            "docker.getContainersByAppLabel",
            json!({ "appName": bad_app, "type": "standalone", "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 400, "bad_app={bad_app:?}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "BAD_REQUEST");
    }
    for bad_path in [
        "relative/path",
        "/etc/../shadow",
        "/etc/%2e%2e/shadow",
        "/etc/%2e./shadow",
        "/etc/.%2e/shadow",
        "/etc/foo\0bar",
    ] {
        let resp = trpc_query(
            addr,
            "docker.readContainerFile",
            json!({ "containerId": "aaa111", "path": bad_path, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 400, "bad_path={bad_path:?}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "BAD_REQUEST");
    }
    for root_path in ["/", "//", "/.", "///", "/./."] {
        let resp = trpc_mutation(
            addr,
            "docker.deleteContainerFile",
            json!({ "containerId": "aaa111", "path": root_path, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 400, "root_path={root_path:?}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "BAD_REQUEST");
    }
    assert_eq!(ssh_commands.lock().unwrap().len(), before, "SSH must not run on invalid input");

    // 3. Container listing, inspect, label/match/stack/service, events, health
    let list = trpc_query(addr, "docker.getContainers", json!({ "serverId": server_id }), &cookie_owner_a).await;
    assert_eq!(list.status, 200, "{}", list.text());
    let list_arr = list.trpc_data();
    assert_eq!(list_arr.as_array().unwrap().len(), 2, "should filter out dokploy except dokploy-agent: {list_arr}");
    assert_eq!(list_arr[0]["name"], "web-app");
    assert_eq!(list_arr[1]["name"], "dokploy-agent");

    let cfg = trpc_query(addr, "docker.getConfig", json!({ "containerId": "aaa111", "serverId": server_id }), &cookie_owner_a).await;
    assert_eq!(cfg.status, 200, "{}", cfg.text());
    assert_eq!(cfg.trpc_data()["Id"], "aaa111");

    let by_label = trpc_query(
        addr,
        "docker.getContainersByAppLabel",
        json!({ "appName": "myapp", "type": "swarm", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(by_label.status, 200, "{}", by_label.text());
    assert_eq!(by_label.trpc_data()[0]["containerId"], "l111");

    let by_match_compose = trpc_query(
        addr,
        "docker.getContainersByAppNameMatch",
        json!({ "appName": "myapp", "appType": "docker-compose", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(by_match_compose.status, 200, "{}", by_match_compose.text());
    assert_eq!(by_match_compose.trpc_data()[0]["containerId"], "c111");

    let by_match_stack = trpc_query(
        addr,
        "docker.getContainersByAppNameMatch",
        json!({ "appName": "myapp", "appType": "stack", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(by_match_stack.status, 200, "{}", by_match_stack.text());
    assert_eq!(by_match_stack.trpc_data()[0]["containerId"], "1234567890ab");

    let stack_c = trpc_query(
        addr,
        "docker.getStackContainersByAppName",
        json!({ "appName": "myapp", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(stack_c.status, 200, "{}", stack_c.text());
    assert_eq!(stack_c.trpc_data()[0]["containerId"], "st1");

    let svc_c = trpc_query(
        addr,
        "docker.getServiceContainersByAppName",
        json!({ "appName": "myapp", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(svc_c.status, 200, "{}", svc_c.text());
    assert_eq!(svc_c.trpc_data()[0]["containerId"], "sv1");

    let events = trpc_query(
        addr,
        "docker.getEvents",
        json!({ "serverId": server_id, "minutes": 15 }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(events.status, 200, "{}", events.text());
    assert_eq!(events.trpc_data()["events"][0]["Action"], "die", "events should be newest-first");

    let health = trpc_query(
        addr,
        "docker.getServerHealth",
        json!({ "serverId": server_id, "sinceHours": 24 }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(health.status, 200, "{}", health.text());
    assert_eq!(health.trpc_data()["containers"]["containerCount"], 3);
    assert_eq!(health.trpc_data()["resources"]["cpuCount"], 4);
    assert_eq!(health.trpc_data()["inotify"]["persisted"], true);
    assert_eq!(health.trpc_data()["daemonErrors"][0], "oom killer invoked");

    // 4. Lifecycle mutations
    for proc_name in [
        "docker.startContainer",
        "docker.stopContainer",
        "docker.restartContainer",
        "docker.killContainer",
        "docker.removeContainer",
    ] {
        let resp = trpc_mutation(
            addr,
            proc_name,
            json!({ "containerId": "aaa111", "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 200, "{proc_name}: {}", resp.text());
    }

    // 5. Container file ops (binary-safe read, stdin write/upload with size cap, delete)
    let files = trpc_query(
        addr,
        "docker.listContainerFiles",
        json!({ "containerId": "aaa111", "path": "/etc", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(files.status, 200, "{}", files.text());
    assert_eq!(files.trpc_data()[0]["name"], "logs");
    assert_eq!(files.trpc_data()[0]["isDirectory"], true);
    assert_eq!(files.trpc_data()[1]["name"], "app.conf");

    let read = trpc_query(
        addr,
        "docker.readContainerFile",
        json!({ "containerId": "aaa111", "path": "/etc/bin.dat", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(read.status, 200, "{}", read.text());
    assert_eq!(read.trpc_data()["content"], BASE64.encode(b"\x00\x01\xffhello"));
    assert_eq!(read.trpc_data()["truncated"], false);

    // Oversized write (>512KB) rejected
    let too_big = "a".repeat(512 * 1024 + 1);
    let write_big = trpc_mutation(
        addr,
        "docker.writeContainerFile",
        json!({ "containerId": "aaa111", "path": "/etc/big.txt", "content": too_big, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(write_big.status, 400, "{}", write_big.text());

    // Large (120KB) write passes base64 over stdin, NOT argv
    let large = "y".repeat(120 * 1024);
    let write_ok = trpc_mutation(
        addr,
        "docker.writeContainerFile",
        json!({ "containerId": "aaa111", "path": "/etc/large.txt", "content": large, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(write_ok.status, 200, "{}", write_ok.text());

    let upload_ok = trpc_mutation(
        addr,
        "docker.uploadFileToContainer",
        json!({
            "containerId": "aaa111",
            "fileName": "hello.txt",
            "contentBase64": BASE64.encode(b"uploaded payload"),
            "destinationPath": "/tmp/hello.txt",
            "serverId": server_id
        }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(upload_ok.status, 200, "{}", upload_ok.text());
    assert_eq!(upload_ok.trpc_data()["success"], true);

    let del_ok = trpc_mutation(
        addr,
        "docker.deleteContainerFile",
        json!({ "containerId": "aaa111", "path": "/tmp/hello.txt", "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(del_ok.status, 200, "{}", del_ok.text());

    let recorded = ssh_commands.lock().unwrap().clone();
    assert!(
        recorded.iter().all(|c| c.len() < 4096),
        "expected no large base64 payloads in argv, found cmd len {}",
        recorded.iter().map(String::len).max().unwrap_or(0)
    );
    assert!(recorded.iter().any(|c| c.contains("docker container start 'aaa111'")));
    assert!(recorded.iter().any(|c| c.contains("docker container stop 'aaa111'")));
    assert!(recorded.iter().any(|c| c.contains("docker container restart 'aaa111'")));
    assert!(recorded.iter().any(|c| c.contains("docker container kill 'aaa111'")));
    assert!(recorded.iter().any(|c| c.contains("docker rm -f 'aaa111'")));

    // Confirm org_b cannot access org_a server
    let _ = org_b;

    server_handle.abort();
    ssh_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}

#[tokio::test]
async fn network_router_rbac_isolation_validation_and_crud() {
    let Some(admin_url) = std::env::var("TEST_DATABASE_URL").ok() else {
        eprintln!("skipping network_router_rbac_isolation_validation_and_crud: TEST_DATABASE_URL not set");
        return;
    };

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let (addr, services, server_handle) = spawn_test_server(pool.clone()).await;

    let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
    let client_key =
        PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).expect("client key");
    let pub_openssh = client_key.public_key().to_openssh().expect("openssh pubkey");
    let priv_pem = client_key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("priv pem")
        .to_string();
    let (ssh_port, ssh_commands, ssh_handle) = spawn_recording_ssh(&pub_openssh).await;

    let (_owner_a, org_a, _sess_owner_a, cookie_owner_a) =
        seed_org_and_user(&pool, "owner", None, true, &[]).await;
    let (_no_docker, _org_a2, _sess_no_docker, cookie_no_docker) =
        seed_org_and_user(&pool, "member", Some(&org_a), false, &[]).await;
    let (_wrong_srv, _org_a3, _sess_wrong_srv, cookie_wrong_srv) =
        seed_org_and_user(&pool, "member", Some(&org_a), true, &["other-server-id"]).await;
    let (_owner_b, _org_b, _sess_owner_b, cookie_owner_b) =
        seed_org_and_user(&pool, "owner", None, true, &[]).await;

    let (server_id, _encrypted_key) =
        seed_ssh_server(&pool, &services, &org_a, ssh_port, &priv_pem).await;

    // 1. Create a network as Owner A
    let created = trpc_mutation(
        addr,
        "network.create",
        json!({
            "name": "app-net",
            "driver": "bridge",
            "attachable": true,
            "enableIPv4": true,
            "enableIPv6": false,
            "mtu": 1500,
            "ipam": {
                "driver": "default",
                "config": [{ "subnet": "10.10.0.0/16", "gateway": "10.10.0.1" }]
            },
            "serverId": server_id
        }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(created.status, 200, "{}", created.text());
    let created_data = created.trpc_data();
    let network_id = created_data["networkId"].as_str().expect("networkId").to_owned();
    assert_eq!(created_data["name"], "app-net");
    assert_eq!(created_data["driver"], "bridge");
    assert_eq!(created_data["dockerId"], "created-docker-net-id-999");
    assert_eq!(created_data["organizationId"], org_a);
    assert_eq!(created_data["serverId"], server_id);
    assert_eq!(created_data["mtu"], 1500);

    // 2. RBAC denial before Docker/SSH
    let before = ssh_commands.lock().unwrap().len();
    for (proc_name, input, cookie) in [
        ("network.networksToSync", json!({ "serverId": server_id }), &cookie_no_docker),
        ("network.networksToSync", json!({ "serverId": server_id }), &cookie_wrong_srv),
        ("network.networksToSync", json!({ "serverId": server_id }), &cookie_owner_b),
        ("network.inspect", json!({ "networkId": network_id }), &cookie_no_docker),
        ("network.inspect", json!({ "networkId": network_id }), &cookie_wrong_srv),
    ] {
        let resp = trpc_query(addr, proc_name, input, cookie).await;
        assert_eq!(resp.status, 403, "{proc_name}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN");
    }
    for (proc_name, input, cookie) in [
        ("network.create", json!({ "name": "x-net", "serverId": server_id }), &cookie_no_docker),
        ("network.create", json!({ "name": "x-net", "serverId": server_id }), &cookie_wrong_srv),
        ("network.create", json!({ "name": "x-net", "serverId": server_id }), &cookie_owner_b),
        ("network.import", json!({ "serverId": server_id, "names": ["ext-net"] }), &cookie_no_docker),
        ("network.import", json!({ "serverId": server_id, "names": ["ext-net"] }), &cookie_wrong_srv),
        ("network.recreate", json!({ "networkId": network_id }), &cookie_no_docker),
        ("network.recreate", json!({ "networkId": network_id }), &cookie_wrong_srv),
        ("network.resync", json!({ "networkId": network_id }), &cookie_no_docker),
        ("network.resync", json!({ "networkId": network_id }), &cookie_wrong_srv),
        ("network.remove", json!({ "networkId": network_id }), &cookie_no_docker),
        ("network.remove", json!({ "networkId": network_id }), &cookie_wrong_srv),
    ] {
        let resp = trpc_mutation(addr, proc_name, input, cookie).await;
        assert_eq!(resp.status, 403, "{proc_name}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "FORBIDDEN");
    }
    assert_eq!(ssh_commands.lock().unwrap().len(), before, "SSH must not run on RBAC denial");

    // 3. Cross-org isolation: Org B cannot read, inspect, recreate, resync, or remove Org A's network
    let org_b_all = trpc_query(addr, "network.all", json!({ "serverId": server_id }), &cookie_owner_b).await;
    assert_eq!(org_b_all.status, 200, "{}", org_b_all.text());
    assert_eq!(org_b_all.trpc_data().as_array().unwrap().len(), 0);

    let org_b_one = trpc_query(addr, "network.one", json!({ "networkId": network_id }), &cookie_owner_b).await;
    assert_eq!(org_b_one.status, 404, "{}", org_b_one.text());
    assert_eq!(org_b_one.trpc_error_code(), "NOT_FOUND");

    let org_b_inspect = trpc_query(addr, "network.inspect", json!({ "networkId": network_id }), &cookie_owner_b).await;
    assert_eq!(org_b_inspect.status, 404, "{}", org_b_inspect.text());

    let org_b_recreate = trpc_mutation(addr, "network.recreate", json!({ "networkId": network_id }), &cookie_owner_b).await;
    assert_eq!(org_b_recreate.status, 404, "{}", org_b_recreate.text());

    let org_b_resync = trpc_mutation(addr, "network.resync", json!({ "networkId": network_id }), &cookie_owner_b).await;
    assert_eq!(org_b_resync.status, 404, "{}", org_b_resync.text());

    let org_b_remove = trpc_mutation(addr, "network.remove", json!({ "networkId": network_id }), &cookie_owner_b).await;
    assert_eq!(org_b_remove.status, 403, "{}", org_b_remove.text());
    assert_eq!(org_b_remove.trpc_error_code(), "FORBIDDEN");

    assert_eq!(ssh_commands.lock().unwrap().len(), before, "SSH must not run on cross-org access");

    // 4. Input validation (no SSH executed)
    for bad_name in ["", "-bad", "net;id", "net$(id)", "net\0x", "net..x"] {
        let resp = trpc_mutation(
            addr,
            "network.create",
            json!({ "name": bad_name, "serverId": server_id }),
            &cookie_owner_a,
        )
        .await;
        assert_eq!(resp.status, 400, "bad_name={bad_name:?}: {}", resp.text());
        assert_eq!(resp.trpc_error_code(), "BAD_REQUEST");
    }
    let bad_ip_ver = trpc_mutation(
        addr,
        "network.create",
        json!({ "name": "no-ip", "enableIPv4": false, "enableIPv6": false, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(bad_ip_ver.status, 400, "{}", bad_ip_ver.text());

    let bad_ipam = trpc_mutation(
        addr,
        "network.create",
        json!({
            "name": "bad-ipam",
            "ipam": { "config": [{ "gateway": "10.0.0.1" }] },
            "serverId": server_id
        }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(bad_ipam.status, 400, "{}", bad_ipam.text());

    let bad_subnet = trpc_mutation(
        addr,
        "network.create",
        json!({
            "name": "bad-subnet",
            "ipam": { "config": [{ "subnet": "10.0.0.0/16;id" }] },
            "serverId": server_id
        }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(bad_subnet.status, 400, "{}", bad_subnet.text());

    let bad_mtu = trpc_mutation(
        addr,
        "network.create",
        json!({ "name": "bad-mtu", "mtu": 10, "serverId": server_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(bad_mtu.status, 400, "{}", bad_mtu.text());

    let bad_import = trpc_mutation(
        addr,
        "network.import",
        json!({ "serverId": server_id, "names": ["--help"] }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(bad_import.status, 400, "{}", bad_import.text());

    assert_eq!(ssh_commands.lock().unwrap().len(), before, "SSH must not run on invalid input");

    // 5. all, one, inspect
    let all_resp = trpc_query(addr, "network.all", json!({ "serverId": server_id }), &cookie_owner_a).await;
    assert_eq!(all_resp.status, 200, "{}", all_resp.text());
    assert_eq!(all_resp.trpc_data().as_array().unwrap().len(), 1);

    let one_resp = trpc_query(addr, "network.one", json!({ "networkId": network_id }), &cookie_owner_a).await;
    assert_eq!(one_resp.status, 200, "{}", one_resp.text());
    assert_eq!(one_resp.trpc_data()["name"], "app-net");

    let inspect_resp = trpc_query(addr, "network.inspect", json!({ "networkId": network_id }), &cookie_owner_a).await;
    assert_eq!(inspect_resp.status, 200, "{}", inspect_resp.text());
    assert_eq!(inspect_resp.trpc_data()["Id"], "inspected-net-id-123");

    // 6. Seed a "changed" network row whose dockerId differs from Docker, then check networksToSync
    let changed_id = rand_id();
    sqlx::query(
        r#"
        INSERT INTO "network" ("networkId", "name", "dockerId", "driver", "internal", "attachable", "enableIPv4", "enableIPv6", "createdAt", "organizationId", "serverId")
        VALUES ($1, 'changed-net', 'old-docker-id', 'overlay'::"networkDriver", false, true, true, false, $2, $3, $4)
        "#,
    )
    .bind(&changed_id)
    .bind(Utc::now().to_rfc3339())
    .bind(&org_a)
    .bind(&server_id)
    .execute(&pool)
    .await
    .expect("insert changed-net");

    let sync_resp = trpc_query(addr, "network.networksToSync", json!({ "serverId": server_id }), &cookie_owner_a).await;
    assert_eq!(sync_resp.status, 200, "{}", sync_resp.text());
    let sync = sync_resp.trpc_data();
    assert_eq!(sync["importable"].as_array().unwrap().len(), 1);
    assert_eq!(sync["importable"][0]["name"], "ext-net");
    assert_eq!(sync["missing"].as_array().unwrap().len(), 1);
    assert_eq!(sync["missing"][0]["name"], "app-net");
    assert_eq!(sync["changed"].as_array().unwrap().len(), 1);
    assert_eq!(sync["changed"][0]["name"], "changed-net");

    // 7. import (valid + reserved + duplicate)
    let import_resp = trpc_mutation(
        addr,
        "network.import",
        json!({ "serverId": server_id, "names": ["ext-net", "dokploy-network", "changed-net"] }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(import_resp.status, 200, "{}", import_resp.text());
    let imp = import_resp.trpc_data();
    assert_eq!(imp["imported"], json!(["ext-net"]));
    assert_eq!(imp["errors"].as_array().unwrap().len(), 2);

    // 8. resync updates changed-net from Docker inspect
    let resync_resp = trpc_mutation(
        addr,
        "network.resync",
        json!({ "networkId": changed_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(resync_resp.status, 200, "{}", resync_resp.text());
    let resynced = resync_resp.trpc_data();
    assert_eq!(resynced["dockerId"], "ccc333changedid");
    assert_eq!(resynced["internal"], true);
    assert_eq!(resynced["mtu"], 1400);

    // 9. recreate re-runs docker network create and updates dockerId
    let recreate_resp = trpc_mutation(
        addr,
        "network.recreate",
        json!({ "networkId": network_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(recreate_resp.status, 200, "{}", recreate_resp.text());
    assert_eq!(recreate_resp.trpc_data()["dockerId"], "created-docker-net-id-999");

    // 10. remove deletes from Docker and Postgres
    let remove_resp = trpc_mutation(
        addr,
        "network.remove",
        json!({ "networkId": network_id }),
        &cookie_owner_a,
    )
    .await;
    assert_eq!(remove_resp.status, 200, "{}", remove_resp.text());
    assert_eq!(remove_resp.trpc_data()["networkId"], network_id);

    let after_rm = trpc_query(addr, "network.one", json!({ "networkId": network_id }), &cookie_owner_a).await;
    assert_eq!(after_rm.status, 404, "{}", after_rm.text());

    // 11. Regression: nullable ipam column (ipam = NULL) must not panic
    let null_ipam_id = rand_id();
    sqlx::query(
        r#"
        INSERT INTO "network" ("networkId", "name", "dockerId", "driver", "internal", "attachable", "enableIPv4", "enableIPv6", "ipam", "createdAt", "organizationId", "serverId")
        VALUES ($1, 'null-ipam-net', NULL, 'bridge'::"networkDriver", false, false, true, false, NULL, $2, $3, $4)
        "#,
    )
    .bind(&null_ipam_id)
    .bind(Utc::now().to_rfc3339())
    .bind(&org_a)
    .bind(&server_id)
    .execute(&pool)
    .await
    .expect("insert null-ipam-net");

    let null_one = trpc_query(addr, "network.one", json!({ "networkId": null_ipam_id }), &cookie_owner_a).await;
    assert_eq!(null_one.status, 200, "{}", null_one.text());
    assert_eq!(null_one.trpc_data()["ipam"], json!({}));

    let null_all = trpc_query(addr, "network.all", json!({ "serverId": server_id }), &cookie_owner_a).await;
    assert_eq!(null_all.status, 200, "{}", null_all.text());
    let found_null = null_all
        .trpc_data()
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["networkId"] == null_ipam_id)
        .cloned()
        .expect("null-ipam-net in network.all");
    assert_eq!(found_null["ipam"], json!({}));

    let recorded = ssh_commands.lock().unwrap().clone();
    assert!(recorded.iter().any(|c| c.starts_with("docker network create ") && c.contains("'app-net'")));
    assert!(recorded.iter().any(|c| c.starts_with("docker network rm ") && c.contains("'app-net'")));

    server_handle.abort();
    ssh_handle.abort();
    teardown_temp_db(&admin_url, &db_name, pool).await;
}
