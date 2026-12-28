//! Build & deploy worker wired into `dogploy_queue::DeploymentQueue`.
//!
//! Security invariants:
//! - Never writes decrypted SSH private keys, environment secret values, or
//!   registry passwords into deployment logs or `"deployment"."errorMessage"`.
//!   `SecretRedactor` scrubs all known plaintext secrets from every log chunk
//!   and error string as defense-in-depth.
//! - Quotes every dynamic command argument with `dogploy_runtime::shell_quote`.
//! - Sends multi-line compose YAML, `.env`, static build files, registry login
//!   passwords, and Traefik dynamic YAML over stdin (never command argv).
//! - Confines deployment log files strictly inside `paths.logs_path().join(app_name)`.
//! - Applies `.kill_on_drop(true)` and `tokio::time::timeout` to local subprocesses.
//! - Never overwrites a `"deployment"` row already marked `'cancelled'`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use dogploy_crypto::FieldCipher;
use dogploy_db::PgPool;
use dogploy_queue::{DeploymentTarget, ProcessorFn, QueueJobSnapshot};
use dogploy_runtime::{
    shell_quote, BasePaths, DockerClient, DockerCredentials, ServiceSpec, SshPool, SshTarget,
    StreamChunk,
};
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::api::context::generate_id;
use crate::api::domain::sync_app_traefik_yaml_with_deps;

const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_REMOTE_BASE: &str = "/etc/dokploy";
const NGINX_SPA_CONF: &str = r#"worker_processes 1;

events {
  worker_connections 1024;
}

http {
  include mime.types;
  default_type application/octet-stream;
  access_log /dev/stdout;
  error_log /dev/stderr;

  server {
    listen 80;
    location / {
      root /usr/share/nginx/html;
      index index.html index.htm;
      try_files $uri $uri/ /index.html;
    }
  }
}
"#;

/// Lightweight dependency bundle for the background deploy worker.
///
/// Deliberately avoids holding `Arc<AppServices>` so there is no circular
/// reference cycle between `AppServices` and `DeploymentQueue`.
#[derive(Clone)]
pub struct DeployerDeps {
    pub pool: PgPool,
    pub cipher: Arc<FieldCipher>,
    pub ssh: SshPool,
    pub docker: Option<DockerClient>,
    pub paths: BasePaths,
    pub command_timeout: Duration,
}

impl DeployerDeps {
    pub fn new(
        pool: PgPool,
        cipher: FieldCipher,
        ssh: SshPool,
        docker: Option<DockerClient>,
        paths: BasePaths,
    ) -> Self {
        Self {
            pool,
            cipher: Arc::new(cipher),
            ssh,
            docker,
            paths,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }

    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }
}

/// Constructs a `DeploymentQueue` processor closure backed by `process_job`.
pub fn make_processor(deps: DeployerDeps) -> ProcessorFn {
    Arc::new(move |job| {
        let deps = deps.clone();
        Box::pin(async move { process_job(&deps, &job).await })
    })
}

/// Rejects path traversal, separators, NUL bytes, and leading dots/dashes.
pub fn validate_safe_segment(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > 192
        || raw.starts_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {label}: unsafe path segment"));
    }
    Ok(())
}

/// Resolves a deployment log path strictly inside `paths.logs_path().join(app_name)`.
pub fn resolve_log_file_path(
    paths: &BasePaths,
    app_name: &str,
    deployment_id: &str,
) -> Result<PathBuf, String> {
    validate_safe_segment(app_name, "appName")?;
    validate_safe_segment(deployment_id, "deploymentId")?;
    let logs_root = paths.logs_path();
    let app_dir = logs_root.join(app_name);
    let log_file = app_dir.join(format!("{deployment_id}.log"));
    if !log_file.starts_with(&logs_root) {
        return Err("resolved log path escapes logs directory".to_owned());
    }
    Ok(log_file)
}

fn validate_safe_relative_path(raw: &str, label: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(format!("invalid {label}"));
    }
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(".".to_owned());
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(format!("invalid {label}: path traversal is not allowed"));
    }
    Ok(trimmed.to_owned())
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Defense-in-depth redactor stripping known secret values from logs and error strings.
#[derive(Clone, Default)]
struct SecretRedactor {
    secrets: Vec<String>,
}

impl SecretRedactor {
    fn add(&mut self, secret: &str) {
        let trimmed = secret.trim();
        if trimmed.len() >= 4 {
            self.secrets.push(trimmed.to_owned());
        }
        // Also redact individual non-trivial lines (e.g. PEM private keys).
        if secret.contains('\n') {
            for line in secret.lines() {
                let l = line.trim();
                if l.len() >= 12 && !l.starts_with("-----") {
                    self.secrets.push(l.to_owned());
                }
            }
        }
    }

    fn redact(&self, input: &str) -> String {
        let mut out = input.to_owned();
        for s in &self.secrets {
            if out.contains(s) {
                out = out.replace(s, "[REDACTED]");
            }
        }
        out
    }
}

/// Thread-safe append-only deployment log file sink with automatic secret redaction.
#[derive(Clone)]
struct LogSink {
    redactor: Arc<Mutex<SecretRedactor>>,
    file: Arc<Mutex<std::fs::File>>,
}

impl LogSink {
    fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create log directory: {e}"))?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("failed to open log file: {e}"))?;
        Ok(Self {
            redactor: Arc::new(Mutex::new(SecretRedactor::default())),
            file: Arc::new(Mutex::new(file)),
        })
    }

    fn add_secret(&self, secret: &str) {
        self.redactor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(secret);
    }

    fn redact(&self, text: &str) -> String {
        self.redactor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .redact(text)
    }

    fn write_line(&self, line: &str) {
        let safe = self.redact(line);
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(f, "{safe}");
    }

    fn write_chunk(&self, chunk: &[u8]) {
        let text = String::from_utf8_lossy(chunk);
        let safe = self.redact(&text);
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(safe.as_bytes());
    }
}

struct RegistryAuth {
    username: String,
    password: String,
    registry_url: String,
    image_prefix: Option<String>,
}

struct ApplicationRecord {
    application_id: String,
    app_name: String,
    env: Option<String>,
    project_env: Option<String>,
    env_env: Option<String>,
    build_args: Option<String>,
    source_type: String,
    build_type: String,
    docker_image: Option<String>,
    username: Option<String>,
    password: Option<String>,
    registry_url: Option<String>,
    custom_git_url: Option<String>,
    custom_git_branch: Option<String>,
    custom_git_build_path: Option<String>,
    custom_git_ssh_key_id: Option<String>,
    dockerfile: Option<String>,
    docker_context_path: Option<String>,
    docker_build_stage: Option<String>,
    build_path: Option<String>,
    publish_directory: Option<String>,
    is_static_spa: bool,
    clean_cache: bool,
    replicas: i32,
    heroku_version: String,
    railpack_version: String,
    server_id: Option<String>,
    build_server_id: Option<String>,
    registry_id: Option<String>,
    build_registry_id: Option<String>,
}

struct ComposeRecord {
    compose_id: String,
    app_name: String,
    env: Option<String>,
    project_env: Option<String>,
    env_env: Option<String>,
    compose_file: String,
    source_type: String,
    compose_type: String,
    custom_git_url: Option<String>,
    custom_git_branch: Option<String>,
    custom_git_ssh_key_id: Option<String>,
    compose_path: String,
    create_env_file: bool,
    server_id: Option<String>,
}

fn decrypt_opt(cipher: &FieldCipher, raw: Option<String>) -> Option<String> {
    raw.filter(|s| !s.is_empty())
        .and_then(|s| cipher.decrypt(&s).ok())
}

fn parse_env_pairs(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                let val = v
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_owned();
                out.push((key.to_owned(), val));
            }
        }
    }
    out
}

fn merge_env_vars(
    project_env: Option<&str>,
    environment_env: Option<&str>,
    service_env: Option<&str>,
) -> Vec<(String, String)> {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for src in [project_env, environment_env, service_env]
        .into_iter()
        .flatten()
    {
        for (k, v) in parse_env_pairs(src) {
            if !map.contains_key(&k) {
                order.push(k.clone());
            }
            map.insert(k, v);
        }
    }
    order
        .into_iter()
        .filter_map(|k| map.remove(&k).map(|v| (k, v)))
        .collect()
}

fn register_env_secrets(log: &LogSink, vars: &[(String, String)]) {
    for (_, val) in vars {
        log.add_secret(val);
    }
}

async fn load_ssh_target(
    deps: &DeployerDeps,
    server_id: &str,
) -> Result<SshTarget, String> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."ipAddress", s."port", s."username", k."privateKey" AS private_key
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&deps.pool)
    .await
    .map_err(|e| format!("failed to load server: {e}"))?;

    let Some(row) = row else {
        return Err(format!("server {server_id} not found"));
    };
    let enc: Option<String> = row.get("private_key");
    let Some(enc) = enc.filter(|s| !s.is_empty()) else {
        return Err(format!("server {server_id} has no SSH key configured"));
    };
    let pem = deps
        .cipher
        .decrypt(&enc)
        .map_err(|_| "failed to decrypt server SSH key".to_owned())?;
    let port = u16::try_from(row.get::<i32, _>("port"))
        .map_err(|_| "invalid server SSH port".to_owned())?;
    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem: pem,
        host_key_fingerprint: None,
    })
}

async fn load_ssh_key_pem(deps: &DeployerDeps, ssh_key_id: &str) -> Result<String, String> {
    let enc: Option<String> = sqlx::query_scalar(
        r#"SELECT "privateKey" FROM "ssh-key" WHERE "sshKeyId" = $1 LIMIT 1"#,
    )
    .bind(ssh_key_id)
    .fetch_optional(&deps.pool)
    .await
    .map_err(|e| format!("failed to load git SSH key: {e}"))?;
    let Some(enc) = enc.filter(|s| !s.is_empty()) else {
        return Err("git SSH key not found".to_owned());
    };
    deps.cipher
        .decrypt(&enc)
        .map_err(|_| "failed to decrypt git SSH key".to_owned())
}

async fn load_registry_auth(
    deps: &DeployerDeps,
    registry_id: &str,
) -> Result<Option<RegistryAuth>, String> {
    let row = sqlx::query(
        r#"
        SELECT "username", "password", "registryUrl", "imagePrefix"
        FROM "registry"
        WHERE "registryId" = $1
        LIMIT 1
        "#,
    )
    .bind(registry_id)
    .fetch_optional(&deps.pool)
    .await
    .map_err(|e| format!("failed to load registry: {e}"))?;

    let Some(row) = row else {
        return Ok(None);
    };
    let enc_pass: String = row.get("password");
    let password = deps
        .cipher
        .decrypt(&enc_pass)
        .map_err(|_| "failed to decrypt registry password".to_owned())?;
    Ok(Some(RegistryAuth {
        username: row.get("username"),
        password,
        registry_url: row.get("registryUrl"),
        image_prefix: row.get("imagePrefix"),
    }))
}

async fn run_local_command(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    log: &LogSink,
) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;

    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(bytes)
                .await
                .map_err(|e| format!("failed to write stdin to {program}: {e}"))?;
            drop(stdin);
        }
    }

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let log_out = log.clone();
    let stdout_task = tokio::spawn(async move {
        if let Some(mut r) = stdout.take() {
            let mut buf = [0u8; 4096];
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                log_out.write_chunk(&buf[..n]);
            }
        }
    });
    let log_err = log.clone();
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_capture = Arc::clone(&stderr_buf);
    let stderr_task = tokio::spawn(async move {
        if let Some(mut r) = stderr.take() {
            let mut buf = [0u8; 4096];
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                log_err.write_chunk(&buf[..n]);
                let mut cap = stderr_capture.lock().unwrap_or_else(|e| e.into_inner());
                if cap.len() < 4096 {
                    cap.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            }
        }
    });

    let status = tokio::time::timeout(timeout, child.wait())
        .await
        .map_err(|_| format!("{program} timed out after {}s", timeout.as_secs()))?
        .map_err(|e| format!("failed waiting for {program}: {e}"))?;

    let _ = stdout_task.await;
    let _ = stderr_task.await;

    if !status.success() {
        let code = status.code().unwrap_or(-1);
        let tail = stderr_buf.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let msg = if tail.trim().is_empty() {
            format!("{program} exited with status {code}")
        } else {
            format!("{program} exited with status {code}: {}", tail.trim())
        };
        return Err(log.redact(&msg));
    }
    Ok(())
}

async fn run_remote_streaming(
    deps: &DeployerDeps,
    target: &SshTarget,
    command: &str,
    log: &LogSink,
) -> Result<(), String> {
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_capture = Arc::clone(&stderr_buf);
    let log_cb = log.clone();

    let exit_code = deps
        .ssh
        .exec_streaming(target, command, move |chunk| match chunk {
            StreamChunk::Stdout(bytes) => log_cb.write_chunk(&bytes),
            StreamChunk::Stderr(bytes) => {
                log_cb.write_chunk(&bytes);
                let mut cap = stderr_capture.lock().unwrap_or_else(|e| e.into_inner());
                if cap.len() < 4096 {
                    cap.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
        })
        .await
        .map_err(|e| log.redact(&format!("remote command failed: {e}")))?;

    if exit_code != 0 {
        let tail = stderr_buf.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let msg = if tail.trim().is_empty() {
            format!("remote command exited with status {exit_code}")
        } else {
            format!("remote command exited with status {exit_code}: {}", tail.trim())
        };
        return Err(log.redact(&msg));
    }
    Ok(())
}

async fn write_file_target(
    deps: &DeployerDeps,
    target: Option<&SshTarget>,
    path: &str,
    content: &[u8],
    mode_0600: bool,
    log: &LogSink,
) -> Result<(), String> {
    if let Some(ssh_target) = target {
        let parent = Path::new(path)
            .parent()
            .and_then(Path::to_str)
            .unwrap_or(".");
        let q_parent = shell_quote(parent).map_err(|e| e.to_string())?;
        let q_path = shell_quote(path).map_err(|e| e.to_string())?;
        let cmd = if mode_0600 {
            format!("umask 077 && mkdir -p {q_parent} && cat > {q_path} && chmod 600 {q_path}")
        } else {
            format!("mkdir -p {q_parent} && cat > {q_path}")
        };
        let out = deps
            .ssh
            .exec_with_stdin(ssh_target, &cmd, content)
            .await
            .map_err(|e| log.redact(&format!("failed to write remote file: {e}")))?;
        if out.exit_code != 0 {
            return Err(log.redact(&format!(
                "failed to write remote file (exit {}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    } else {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory: {e}"))?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        if mode_0600 {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(p)
            .map_err(|e| format!("failed to open file for write: {e}"))?;
        file.write_all(content)
            .map_err(|e| format!("failed to write file: {e}"))?;
        Ok(())
    }
}

async fn docker_login_target(
    deps: &DeployerDeps,
    target: Option<&SshTarget>,
    auth: &RegistryAuth,
    log: &LogSink,
) -> Result<(), String> {
    if auth.username.is_empty() || auth.password.is_empty() {
        return Ok(());
    }
    log.add_secret(&auth.password);
    log.write_line("Authenticating with container registry...");

    let server = if auth.registry_url.is_empty() {
        "docker.io"
    } else {
        auth.registry_url.as_str()
    };

    if let Some(ssh_target) = target {
        let q_user = shell_quote(&auth.username).map_err(|e| e.to_string())?;
        let q_server = shell_quote(server).map_err(|e| e.to_string())?;
        let cmd = format!("docker login --username {q_user} --password-stdin {q_server}");
        let out = deps
            .ssh
            .exec_with_stdin(ssh_target, &cmd, auth.password.as_bytes())
            .await
            .map_err(|e| log.redact(&format!("registry login failed: {e}")))?;
        if out.exit_code != 0 {
            return Err(log.redact(&format!(
                "registry login failed (exit {}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    } else {
        let args = vec![
            "login".to_owned(),
            "--username".to_owned(),
            auth.username.clone(),
            "--password-stdin".to_owned(),
            server.to_owned(),
        ];
        run_local_command(
            "docker",
            &args,
            None,
            Some(auth.password.as_bytes()),
            deps.command_timeout,
            log,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn ensure_deployment_running(
    pool: &PgPool,
    deployment_id: Option<String>,
    title: &str,
    log_path: &Path,
    application_id: Option<&str>,
    compose_id: Option<&str>,
    server_id: Option<&str>,
    build_server_id: Option<&str>,
) -> Result<Option<String>, String> {
    let now = now_iso();
    if let Some(dep_id) = deployment_id {
        let existing: Option<Option<String>> = sqlx::query_scalar(
            r#"SELECT "status"::text FROM "deployment" WHERE "deploymentId" = $1 LIMIT 1"#,
        )
        .bind(&dep_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("failed to check deployment status: {e}"))?;

        match existing {
            Some(Some(status)) if status == "cancelled" => {
                return Ok(None);
            }
            Some(_) => {
                sqlx::query(
                    r#"
                    UPDATE "deployment"
                    SET "status" = 'running'::"deploymentStatus", "startedAt" = $2, "logPath" = $3
                    WHERE "deploymentId" = $1 AND "status" != 'cancelled'
                    "#,
                )
                .bind(&dep_id)
                .bind(&now)
                .bind(log_path.to_string_lossy().as_ref())
                .execute(pool)
                .await
                .map_err(|e| format!("failed to mark deployment running: {e}"))?;
                return Ok(Some(dep_id));
            }
            None => {
                sqlx::query(
                    r#"
                    INSERT INTO "deployment" (
                        "deploymentId", "title", "status", "logPath",
                        "applicationId", "composeId", "serverId", "buildServerId",
                        "createdAt", "startedAt"
                    ) VALUES (
                        $1, $2, 'running'::"deploymentStatus", $3,
                        $4, $5, $6, $7,
                        $8, $8
                    )
                    "#,
                )
                .bind(&dep_id)
                .bind(title)
                .bind(log_path.to_string_lossy().as_ref())
                .bind(application_id)
                .bind(compose_id)
                .bind(server_id)
                .bind(build_server_id)
                .bind(&now)
                .execute(pool)
                .await
                .map_err(|e| format!("failed to insert deployment row: {e}"))?;
                return Ok(Some(dep_id));
            }
        }
    }

    let dep_id = generate_id();
    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "status", "logPath",
            "applicationId", "composeId", "serverId", "buildServerId",
            "createdAt", "startedAt"
        ) VALUES (
            $1, $2, 'running'::"deploymentStatus", $3,
            $4, $5, $6, $7,
            $8, $8
        )
        "#,
    )
    .bind(&dep_id)
    .bind(title)
    .bind(log_path.to_string_lossy().as_ref())
    .bind(application_id)
    .bind(compose_id)
    .bind(server_id)
    .bind(build_server_id)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(|e| format!("failed to create deployment row: {e}"))?;
    Ok(Some(dep_id))
}

async fn finish_deployment(
    pool: &PgPool,
    deployment_id: &str,
    status: &str,
    error_message: Option<&str>,
) -> bool {
    let now = now_iso();
    match sqlx::query(
        r#"
        UPDATE "deployment"
        SET "status" = $2::"deploymentStatus", "finishedAt" = $3, "errorMessage" = $4
        WHERE "deploymentId" = $1 AND "status" != 'cancelled'
        "#,
    )
    .bind(deployment_id)
    .bind(status)
    .bind(&now)
    .bind(error_message)
    .execute(pool)
    .await
    {
        Ok(res) => res.rows_affected() > 0,
        Err(err) => {
            tracing::warn!(error = %err, deployment_id = %deployment_id, "failed to finish deployment row");
            false
        }
    }
}

async fn load_application_record(
    deps: &DeployerDeps,
    application_id: &str,
) -> Result<ApplicationRecord, String> {
    let row = sqlx::query(
        r#"
        SELECT
            a."applicationId", a."appName", a."env", a."buildArgs",
            a."sourceType"::text AS "sourceType",
            a."buildType"::text AS "buildType",
            a."dockerImage", a."username", a."password", a."registryUrl",
            a."customGitUrl", a."customGitBranch", a."customGitBuildPath",
            a."customGitSSHKeyId", a."dockerfile", a."dockerContextPath",
            a."dockerBuildStage", a."buildPath", a."publishDirectory",
            COALESCE(a."isStaticSpa", false) AS "isStaticSpa",
            COALESCE(a."cleanCache", false) AS "cleanCache",
            a."replicas",
            COALESCE(a."herokuVersion", '24') AS "herokuVersion",
            COALESCE(a."railpackVersion", '0.15.4') AS "railpackVersion",
            a."serverId", a."buildServerId", a."registryId", a."buildRegistryId",
            e."env" AS "env_env",
            p."env" AS "project_env"
        FROM "application" a
        INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE a."applicationId" = $1
        LIMIT 1
        "#,
    )
    .bind(application_id)
    .fetch_optional(&deps.pool)
    .await
    .map_err(|e| format!("failed to load application: {e}"))?;

    let Some(row) = row else {
        return Err(format!("application {application_id} not found"));
    };

    Ok(ApplicationRecord {
        application_id: row.get("applicationId"),
        app_name: row.get("appName"),
        env: decrypt_opt(&deps.cipher, row.get("env")),
        project_env: decrypt_opt(&deps.cipher, row.get("project_env")),
        env_env: decrypt_opt(&deps.cipher, row.get("env_env")),
        build_args: decrypt_opt(&deps.cipher, row.get("buildArgs")),
        source_type: row.get("sourceType"),
        build_type: row.get("buildType"),
        docker_image: row.get("dockerImage"),
        username: row.get("username"),
        password: decrypt_opt(&deps.cipher, row.get("password")),
        registry_url: row.get("registryUrl"),
        custom_git_url: row.get("customGitUrl"),
        custom_git_branch: row.get("customGitBranch"),
        custom_git_build_path: row.get("customGitBuildPath"),
        custom_git_ssh_key_id: row.get("customGitSSHKeyId"),
        dockerfile: row.get("dockerfile"),
        docker_context_path: row.get("dockerContextPath"),
        docker_build_stage: row.get("dockerBuildStage"),
        build_path: row.get("buildPath"),
        publish_directory: row.get("publishDirectory"),
        is_static_spa: row.get("isStaticSpa"),
        clean_cache: row.get("cleanCache"),
        replicas: row.get("replicas"),
        heroku_version: row.get("herokuVersion"),
        railpack_version: row.get("railpackVersion"),
        server_id: row.get("serverId"),
        build_server_id: row.get("buildServerId"),
        registry_id: row.get("registryId"),
        build_registry_id: row.get("buildRegistryId"),
    })
}

async fn load_compose_record(
    deps: &DeployerDeps,
    compose_id: &str,
) -> Result<ComposeRecord, String> {
    let row = sqlx::query(
        r#"
        SELECT
            c."composeId", c."appName", c."env", c."composeFile",
            c."sourceType"::text AS "sourceType",
            c."composeType"::text AS "composeType",
            c."customGitUrl", c."customGitBranch", c."customGitSSHKeyId",
            c."composePath", c."createEnvFile", c."serverId",
            e."env" AS "env_env",
            p."env" AS "project_env"
        FROM "compose" c
        INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE c."composeId" = $1
        LIMIT 1
        "#,
    )
    .bind(compose_id)
    .fetch_optional(&deps.pool)
    .await
    .map_err(|e| format!("failed to load compose: {e}"))?;

    let Some(row) = row else {
        return Err(format!("compose {compose_id} not found"));
    };

    Ok(ComposeRecord {
        compose_id: row.get("composeId"),
        app_name: row.get("appName"),
        env: decrypt_opt(&deps.cipher, row.get("env")),
        project_env: decrypt_opt(&deps.cipher, row.get("project_env")),
        env_env: decrypt_opt(&deps.cipher, row.get("env_env")),
        compose_file: row.get("composeFile"),
        source_type: row.get("sourceType"),
        compose_type: row.get("composeType"),
        custom_git_url: row.get("customGitUrl"),
        custom_git_branch: row.get("customGitBranch"),
        custom_git_ssh_key_id: row.get("customGitSSHKeyId"),
        compose_path: row.get("composePath"),
        create_env_file: row.get("createEnvFile"),
        server_id: row.get("serverId"),
    })
}

async fn clone_git_repo(
    deps: &DeployerDeps,
    target: Option<&SshTarget>,
    repo_url: &str,
    branch: Option<&str>,
    dest_dir: &str,
    ssh_key_id: Option<&str>,
    log: &LogSink,
) -> Result<(), String> {
    if repo_url.contains('\0') {
        return Err("invalid git URL".to_owned());
    }
    let key_pem = if let Some(kid) = ssh_key_id {
        let pem = load_ssh_key_pem(deps, kid).await?;
        log.add_secret(&pem);
        Some(pem)
    } else {
        None
    };

    log.write_line("Cloning git repository...");

    if let Some(ssh_target) = target {
        let q_dest = shell_quote(dest_dir).map_err(|e| e.to_string())?;
        let q_url = shell_quote(repo_url).map_err(|e| e.to_string())?;
        let branch_flag = match branch.filter(|b| !b.is_empty()) {
            Some(b) => format!(" --branch {}", shell_quote(b).map_err(|e| e.to_string())?),
            None => String::new(),
        };

        if let Some(pem) = key_pem {
            let key_path = format!("{dest_dir}.deploy-key");
            write_file_target(deps, Some(ssh_target), &key_path, pem.as_bytes(), true, log).await?;
            let q_key = shell_quote(&key_path).map_err(|e| e.to_string())?;
            let git_ssh = format!("ssh -i {q_key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null");
            let q_git_ssh = shell_quote(&git_ssh).map_err(|e| e.to_string())?;
            let cmd = format!(
                "rm -rf {q_dest} && GIT_SSH_COMMAND={q_git_ssh} git clone --depth 1{branch_flag} {q_url} {q_dest}; rc=$?; rm -f {q_key}; exit $rc"
            );
            run_remote_streaming(deps, ssh_target, &cmd, log).await
        } else {
            let cmd = format!("rm -rf {q_dest} && git clone --depth 1{branch_flag} {q_url} {q_dest}");
            run_remote_streaming(deps, ssh_target, &cmd, log).await
        }
    } else {
        let dest_path = Path::new(dest_dir);
        if dest_path.exists() {
            let _ = fs::remove_dir_all(dest_path);
        }
        let mut args = vec!["clone".to_owned(), "--depth".to_owned(), "1".to_owned()];
        if let Some(b) = branch.filter(|b| !b.is_empty()) {
            args.push("--branch".to_owned());
            args.push(b.to_owned());
        }
        args.push(repo_url.to_owned());
        args.push(dest_dir.to_owned());

        if let Some(pem) = key_pem {
            let key_path = PathBuf::from(format!("{dest_dir}.deploy-key"));
            write_file_target(deps, None, &key_path.to_string_lossy(), pem.as_bytes(), true, log).await?;
            let q_key = shell_quote(&key_path.to_string_lossy()).map_err(|e| e.to_string())?;
            let mut cmd = Command::new("git");
            cmd.args(&args)
                .env(
                    "GIT_SSH_COMMAND",
                    format!("ssh -i {q_key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"),
                )
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let res = tokio::time::timeout(deps.command_timeout, cmd.output()).await;
            let _ = fs::remove_file(&key_path);
            let output = res
                .map_err(|_| "git clone timed out".to_owned())?
                .map_err(|e| format!("failed to run git clone: {e}"))?;
            log.write_chunk(&output.stdout);
            log.write_chunk(&output.stderr);
            if !output.status.success() {
                return Err(log.redact("git clone failed"));
            }
            Ok(())
        } else {
            run_local_command("git", &args, None, None, deps.command_timeout, log).await
        }
    }
}

async fn build_application_image(
    deps: &DeployerDeps,
    app: &ApplicationRecord,
    build_target: Option<&SshTarget>,
    image_name: &str,
    env_vars: &[(String, String)],
    log: &LogSink,
) -> Result<(), String> {
    let code_dir = if build_target.is_some() {
        format!("{DEFAULT_REMOTE_BASE}/applications/{}/code", app.app_name)
    } else {
        deps.paths
            .applications_path()
            .join(&app.app_name)
            .join("code")
            .to_string_lossy()
            .into_owned()
    };

    if let Some(url) = app.custom_git_url.as_ref().filter(|u| !u.is_empty()) {
        clone_git_repo(
            deps,
            build_target,
            url,
            app.custom_git_branch.as_deref(),
            &code_dir,
            app.custom_git_ssh_key_id.as_deref(),
            log,
        )
        .await?;
    }

    let sub_path = app
        .custom_git_build_path
        .as_deref()
        .or(app.build_path.as_deref())
        .unwrap_or("/");
    let rel_build = validate_safe_relative_path(sub_path, "buildPath")?;
    let build_dir = if rel_build == "." || rel_build == "/" {
        code_dir.clone()
    } else {
        format!("{code_dir}/{}", rel_build.trim_start_matches('/'))
    };

    let build_args = app
        .build_args
        .as_deref()
        .map(parse_env_pairs)
        .unwrap_or_default();
    register_env_secrets(log, &build_args);

    match app.build_type.as_str() {
        "static" => {
            log.write_line("Generating static Nginx Dockerfile...");
            if app.is_static_spa {
                write_file_target(
                    deps,
                    build_target,
                    &format!("{build_dir}/nginx.conf"),
                    NGINX_SPA_CONF.as_bytes(),
                    false,
                    log,
                )
                .await?;
            }
            let pub_dir = app.publish_directory.as_deref().unwrap_or(".");
            let pub_safe = validate_safe_relative_path(pub_dir, "publishDirectory")?;
            let dockerfile = [
                "FROM nginx:alpine".to_owned(),
                "WORKDIR /usr/share/nginx/html/".to_owned(),
                if app.is_static_spa {
                    "COPY nginx.conf /etc/nginx/nginx.conf".to_owned()
                } else {
                    String::new()
                },
                format!("COPY {pub_safe} ."),
                r#"CMD ["nginx", "-g", "daemon off;"]"#.to_owned(),
            ]
            .into_iter()
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
            write_file_target(
                deps,
                build_target,
                &format!("{build_dir}/Dockerfile"),
                dockerfile.as_bytes(),
                false,
                log,
            )
            .await?;
            run_docker_build(deps, app, build_target, &build_dir, "Dockerfile", image_name, &build_args, log).await
        }
        "dockerfile" => {
            let df = app.dockerfile.as_deref().unwrap_or("Dockerfile");
            let df_safe = validate_safe_relative_path(df, "dockerfile")?;
            run_docker_build(deps, app, build_target, &build_dir, &df_safe, image_name, &build_args, log).await
        }
        "nixpacks" => {
            log.write_line("Starting Nixpacks build...");
            let mut args = vec![
                "build".to_owned(),
                build_dir,
                "--name".to_owned(),
                image_name.to_owned(),
            ];
            if app.clean_cache {
                args.push("--no-cache".to_owned());
            }
            for (k, v) in env_vars {
                args.push("--env".to_owned());
                args.push(format!("{k}={v}"));
            }
            run_cli_target(deps, build_target, "nixpacks", &args, log).await
        }
        "railpack" => {
            log.write_line("Starting Railpack build...");
            let plan = format!("{build_dir}/railpack-plan.json");
            let info = format!("{build_dir}/railpack-info.json");
            let mut prep_args = vec![
                "prepare".to_owned(),
                build_dir.clone(),
                "--plan-out".to_owned(),
                plan.clone(),
                "--info-out".to_owned(),
                info,
            ];
            for (k, v) in env_vars {
                prep_args.push("--env".to_owned());
                prep_args.push(format!("{k}={v}"));
            }
            run_cli_target(deps, build_target, "railpack", &prep_args, log).await?;
            let syntax = format!(
                "BUILDKIT_SYNTAX=ghcr.io/railwayapp/railpack-frontend:v{}",
                app.railpack_version
            );
            let build_args = vec![
                "buildx".to_owned(),
                "build".to_owned(),
                "--build-arg".to_owned(),
                syntax,
                "-f".to_owned(),
                plan,
                "--output".to_owned(),
                format!("type=docker,name={image_name}"),
                build_dir,
            ];
            run_cli_target(deps, build_target, "docker", &build_args, log).await
        }
        "heroku_buildpacks" => {
            log.write_line("Starting Heroku Buildpacks build...");
            let builder = format!("heroku/builder:{}", app.heroku_version);
            let args = vec![
                "build".to_owned(),
                image_name.to_owned(),
                "--path".to_owned(),
                build_dir,
                "--builder".to_owned(),
                builder,
            ];
            run_cli_target(deps, build_target, "pack", &args, log).await
        }
        "paketo_buildpacks" => {
            log.write_line("Starting Paketo Buildpacks build...");
            let args = vec![
                "build".to_owned(),
                image_name.to_owned(),
                "--path".to_owned(),
                build_dir,
                "--builder".to_owned(),
                "paketobuildpacks/builder-jammy-base".to_owned(),
            ];
            run_cli_target(deps, build_target, "pack", &args, log).await
        }
        other => Err(format!("unsupported buildType: {other}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_docker_build(
    deps: &DeployerDeps,
    app: &ApplicationRecord,
    build_target: Option<&SshTarget>,
    build_dir: &str,
    dockerfile: &str,
    image_name: &str,
    build_args: &[(String, String)],
    log: &LogSink,
) -> Result<(), String> {
    log.write_line("Starting Docker build...");
    let ctx_path = match app.docker_context_path.as_deref().filter(|s| !s.is_empty()) {
        Some(c) => {
            let rel = validate_safe_relative_path(c, "dockerContextPath")?;
            if rel == "." {
                build_dir.to_owned()
            } else {
                format!("{build_dir}/{rel}")
            }
        }
        None => build_dir.to_owned(),
    };
    let df_full = if dockerfile.starts_with(&format!("{build_dir}/")) {
        dockerfile.to_owned()
    } else {
        format!("{build_dir}/{dockerfile}")
    };
    let mut args = vec![
        "build".to_owned(),
        "-t".to_owned(),
        image_name.to_owned(),
        "-f".to_owned(),
        df_full,
    ];
    if let Some(stage) = app.docker_build_stage.as_deref().filter(|s| !s.is_empty()) {
        args.push("--target".to_owned());
        args.push(stage.to_owned());
    }
    if app.clean_cache {
        args.push("--no-cache".to_owned());
    }
    for (k, v) in build_args {
        args.push("--build-arg".to_owned());
        args.push(format!("{k}={v}"));
    }
    args.push(ctx_path);
    run_cli_target(deps, build_target, "docker", &args, log).await
}

async fn run_cli_target(
    deps: &DeployerDeps,
    target: Option<&SshTarget>,
    program: &str,
    args: &[String],
    log: &LogSink,
) -> Result<(), String> {
    if let Some(ssh_target) = target {
        let mut quoted = Vec::with_capacity(args.len() + 1);
        quoted.push(shell_quote(program).map_err(|e| e.to_string())?);
        for arg in args {
            quoted.push(shell_quote(arg).map_err(|e| e.to_string())?);
        }
        let cmd = quoted.join(" ");
        run_remote_streaming(deps, ssh_target, &cmd, log).await
    } else {
        run_local_command(program, args, None, None, deps.command_timeout, log).await
    }
}

async fn deploy_swarm_service_local(
    docker: &DockerClient,
    app: &ApplicationRecord,
    image: &str,
    env_vars: &[(String, String)],
    auth: Option<&RegistryAuth>,
    log: &LogSink,
) -> Result<(), String> {
    use dogploy_runtime::{
        ServiceSpecMode, ServiceSpecModeReplicated, TaskSpec, TaskSpecContainerSpec,
    };

    log.write_line(&format!("Deploying local Swarm service {}...", app.app_name));
    let env_list: Vec<String> = env_vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let replicas = i64::from(app.replicas.max(1));

    let spec = ServiceSpec {
        name: Some(app.app_name.clone()),
        task_template: Some(TaskSpec {
            container_spec: Some(TaskSpecContainerSpec {
                image: Some(image.to_owned()),
                env: Some(env_list),
                ..Default::default()
            }),
            ..Default::default()
        }),
        mode: Some(ServiceSpecMode {
            replicated: Some(ServiceSpecModeReplicated {
                replicas: Some(replicas),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };

    let creds = auth.map(|a| DockerCredentials {
        username: Some(a.username.clone()),
        password: Some(a.password.clone()),
        serveraddress: Some(a.registry_url.clone()),
        ..Default::default()
    });

    match docker.inspect_service(&app.app_name).await {
        Ok(Some(existing)) => {
            let version = existing
                .version
                .and_then(|v| v.index)
                .unwrap_or(0);
            docker
                .update_service(&app.app_name, version, spec, creds)
                .await
                .map_err(|e| log.redact(&format!("failed to update Swarm service: {e}")))?;
        }
        Ok(None) => {
            docker
                .create_service(spec, creds)
                .await
                .map_err(|e| log.redact(&format!("failed to create Swarm service: {e}")))?;
        }
        Err(e) => {
            return Err(log.redact(&format!("failed to inspect Swarm service: {e}")));
        }
    }
    Ok(())
}

async fn deploy_swarm_service_remote(
    deps: &DeployerDeps,
    target: &SshTarget,
    app: &ApplicationRecord,
    image: &str,
    env_vars: &[(String, String)],
    with_registry_auth: bool,
    log: &LogSink,
) -> Result<(), String> {
    let q_app = shell_quote(&app.app_name).map_err(|e| e.to_string())?;
    let q_image = shell_quote(image).map_err(|e| e.to_string())?;

    let inspect_cmd = format!("docker service inspect {q_app} >/dev/null 2>&1");
    let inspect_out = deps
        .ssh
        .exec(target, &inspect_cmd)
        .await
        .map_err(|e| log.redact(&format!("failed to inspect remote service: {e}")))?;

    let auth_flag = if with_registry_auth {
        " --with-registry-auth"
    } else {
        ""
    };

    if inspect_out.exit_code == 0 {
        log.write_line(&format!("Updating remote Swarm service {}...", app.app_name));
        let mut cmd = format!(
            "docker service update --force{auth_flag} --image {q_image}"
        );
        for (k, v) in env_vars {
            let pair = format!("{k}={v}");
            let q_pair = shell_quote(&pair).map_err(|e| e.to_string())?;
            cmd.push_str(&format!(" --env-add {q_pair}"));
        }
        cmd.push(' ');
        cmd.push_str(&q_app);
        run_remote_streaming(deps, target, &cmd, log).await
    } else {
        log.write_line(&format!("Creating remote Swarm service {}...", app.app_name));
        let replicas = app.replicas.max(1);
        let mut cmd = format!(
            "docker service create --name {q_app} --replicas {replicas}{auth_flag}"
        );
        for (k, v) in env_vars {
            let pair = format!("{k}={v}");
            let q_pair = shell_quote(&pair).map_err(|e| e.to_string())?;
            cmd.push_str(&format!(" --env {q_pair}"));
        }
        cmd.push(' ');
        cmd.push_str(&q_image);
        run_remote_streaming(deps, target, &cmd, log).await
    }
}

async fn run_application_job(
    deps: &DeployerDeps,
    application_id: &str,
    job: &QueueJobSnapshot,
) -> Result<(), String> {
    let app = load_application_record(deps, application_id).await?;
    validate_safe_segment(&app.app_name, "appName")?;

    let dep_id_opt = job
        .data
        .payload
        .get("deploymentId")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let temp_dep_id = dep_id_opt.clone().unwrap_or_else(generate_id);
    let log_path = resolve_log_file_path(&deps.paths, &app.app_name, &temp_dep_id)?;

    let title = job
        .data
        .payload
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("Deployment");

    let active_dep_id = ensure_deployment_running(
        &deps.pool,
        Some(temp_dep_id),
        title,
        &log_path,
        Some(&app.application_id),
        None,
        app.server_id.as_deref(),
        app.build_server_id.as_deref(),
    )
    .await?;

    let Some(deployment_id) = active_dep_id else {
        tracing::info!(application_id = %app.application_id, "skipping cancelled deployment");
        return Ok(());
    };

    let _ = sqlx::query(
        r#"UPDATE "application" SET "applicationStatus" = 'running'::"applicationStatus" WHERE "applicationId" = $1"#,
    )
    .bind(&app.application_id)
    .execute(&deps.pool)
    .await;

    let log = LogSink::open(log_path)?;
    let env_vars = merge_env_vars(
        app.project_env.as_deref(),
        app.env_env.as_deref(),
        app.env.as_deref(),
    );
    register_env_secrets(&log, &env_vars);
    if let Some(ref p) = app.password {
        log.add_secret(p);
    }

    let deploy_result: Result<(), String> = async {
        let deploy_target = match app.server_id.as_deref() {
            Some(sid) => {
                let target = load_ssh_target(deps, sid).await?;
                log.add_secret(&target.private_key_pem);
                Some(target)
            }
            None => None,
        };
        let build_target = match app.build_server_id.as_deref() {
            Some(bsid) if Some(bsid) != app.server_id.as_deref() => {
                let target = load_ssh_target(deps, bsid).await?;
                log.add_secret(&target.private_key_pem);
                Some(target)
            }
            _ => deploy_target.clone(),
        };

        let mut reg_auth = if let Some(ref rid) = app.registry_id {
            load_registry_auth(deps, rid).await?
        } else if let Some(ref rid) = app.build_registry_id {
            load_registry_auth(deps, rid).await?
        } else if app.source_type == "docker" {
            if let (Some(u), Some(p)) = (app.username.as_deref(), app.password.as_deref()) {
                Some(RegistryAuth {
                    username: u.to_owned(),
                    password: p.to_owned(),
                    registry_url: app.registry_url.clone().unwrap_or_default(),
                    image_prefix: None,
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ref auth) = reg_auth {
            log.add_secret(&auth.password);
        }

        let job_type = job
            .data
            .payload
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("deploy");
        let image_name = if job_type == "rollback" {
            let img = job
                .data
                .payload
                .get("image")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "rollback image is missing".to_owned())?;
            img.to_owned()
        } else if app.source_type == "docker" {
            app.docker_image
                .clone()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "dockerImage is required for docker sourceType".to_owned())?
        } else {
            let base = format!("{}:latest", app.app_name);
            let full_image = if let Some(ref auth) = reg_auth {
                match auth.image_prefix.as_deref().filter(|s| !s.is_empty()) {
                    Some(prefix) => format!("{}/{prefix}/{base}", auth.registry_url.trim_end_matches('/')),
                    None if !auth.registry_url.is_empty() => {
                        format!("{}/{base}", auth.registry_url.trim_end_matches('/'))
                    }
                    None => base,
                }
            } else {
                base
            };
            build_application_image(deps, &app, build_target.as_ref(), &full_image, &env_vars, &log)
                .await?;
            if let Some(ref auth) = reg_auth {
                docker_login_target(deps, build_target.as_ref(), auth, &log).await?;
                let push_args = vec!["push".to_owned(), full_image.clone()];
                run_cli_target(deps, build_target.as_ref(), "docker", &push_args, &log).await?;
            }
            full_image
        };

        if let Some(ref auth) = reg_auth {
            if deploy_target.is_some() {
                docker_login_target(deps, deploy_target.as_ref(), auth, &log).await?;
            }
        }

        if let Some(ref ssh_target) = deploy_target {
            deploy_swarm_service_remote(
                deps,
                ssh_target,
                &app,
                &image_name,
                &env_vars,
                reg_auth.is_some(),
                &log,
            )
            .await?;
        } else {
            let Some(ref docker) = deps.docker else {
                return Err("local Docker daemon is unavailable".to_owned());
            };
            deploy_swarm_service_local(
                docker,
                &app,
                &image_name,
                &env_vars,
                reg_auth.as_ref(),
                &log,
            )
            .await?;
        }

        // Prevent accidental lingering reference warning if reg_auth is mutated later
        let _ = reg_auth.take();

        log.write_line("Syncing Traefik dynamic configuration...");
        sync_app_traefik_yaml_with_deps(
            &deps.pool,
            &deps.cipher,
            &deps.ssh,
            &deps.paths,
            &app.application_id,
            &app.app_name,
            app.server_id.as_deref(),
        )
        .await;
        log.write_line("Deployment completed successfully.");
        Ok(())
    }
    .await;

    match deploy_result {
        Ok(()) => {
            if finish_deployment(&deps.pool, &deployment_id, "done", None).await {
                let _ = sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&deps.pool)
                .await;
            }
            Ok(())
        }
        Err(err) => {
            let redacted = log.redact(&err);
            log.write_line(&format!("ERROR: {redacted}"));
            if finish_deployment(&deps.pool, &deployment_id, "error", Some(&redacted)).await {
                let _ = sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'error'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&deps.pool)
                .await;
            }
            Err(redacted)
        }
    }
}

async fn run_compose_job(
    deps: &DeployerDeps,
    compose_id: &str,
    job: &QueueJobSnapshot,
) -> Result<(), String> {
    let cmp = load_compose_record(deps, compose_id).await?;
    validate_safe_segment(&cmp.app_name, "appName")?;

    let dep_id_opt = job
        .data
        .payload
        .get("deploymentId")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let temp_dep_id = dep_id_opt.clone().unwrap_or_else(generate_id);
    let log_path = resolve_log_file_path(&deps.paths, &cmp.app_name, &temp_dep_id)?;

    let title = job
        .data
        .payload
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("Compose Deployment");

    let active_dep_id = ensure_deployment_running(
        &deps.pool,
        Some(temp_dep_id),
        title,
        &log_path,
        None,
        Some(&cmp.compose_id),
        cmp.server_id.as_deref(),
        None,
    )
    .await?;

    let Some(deployment_id) = active_dep_id else {
        tracing::info!(compose_id = %cmp.compose_id, "skipping cancelled compose deployment");
        return Ok(());
    };

    let _ = sqlx::query(
        r#"UPDATE "compose" SET "composeStatus" = 'running'::"applicationStatus" WHERE "composeId" = $1"#,
    )
    .bind(&cmp.compose_id)
    .execute(&deps.pool)
    .await;

    let log = LogSink::open(log_path)?;
    let env_vars = merge_env_vars(
        cmp.project_env.as_deref(),
        cmp.env_env.as_deref(),
        cmp.env.as_deref(),
    );
    register_env_secrets(&log, &env_vars);

    let deploy_result: Result<(), String> = async {
        let target = match cmp.server_id.as_deref() {
            Some(sid) => {
                let t = load_ssh_target(deps, sid).await?;
                log.add_secret(&t.private_key_pem);
                Some(t)
            }
            None => None,
        };

        let code_dir = if target.is_some() {
            format!("{DEFAULT_REMOTE_BASE}/compose/{}/code", cmp.app_name)
        } else {
            deps.paths
                .compose_path()
                .join(&cmp.app_name)
                .join("code")
                .to_string_lossy()
                .into_owned()
        };

        let compose_rel = validate_safe_relative_path(&cmp.compose_path, "composePath")?;
        let compose_file_path = if cmp.source_type == "raw" {
            format!("{code_dir}/docker-compose.yml")
        } else {
            format!("{code_dir}/{compose_rel}")
        };

        if cmp.source_type == "raw" {
            let compose_domains = load_compose_domains(&deps.pool, &cmp.compose_id).await;
            let compose_yaml = if compose_domains.is_empty() {
                cmp.compose_file.clone()
            } else {
                match inject_compose_traefik_labels(
                    &cmp.compose_file,
                    &cmp.app_name,
                    &cmp.compose_type,
                    &compose_domains,
                ) {
                    Ok((updated, injected_count)) => {
                        if injected_count > 0 {
                            log.write_line(&format!(
                                "Injected Traefik labels for {injected_count} domain(s)..."
                            ));
                        }
                        updated
                    }
                    Err(err) => {
                        log.write_line(&format!(
                            "WARNING: skipped Traefik label injection: {err}"
                        ));
                        cmp.compose_file.clone()
                    }
                }
            };
            log.write_line("Writing docker-compose.yml...");
            write_file_target(
                deps,
                target.as_ref(),
                &compose_file_path,
                compose_yaml.as_bytes(),
                false,
                &log,
            )
            .await?;
        } else if let Some(url) = cmp.custom_git_url.as_ref().filter(|u| !u.is_empty()) {
            clone_git_repo(
                deps,
                target.as_ref(),
                url,
                cmp.custom_git_branch.as_deref(),
                &code_dir,
                cmp.custom_git_ssh_key_id.as_deref(),
                &log,
            )
            .await?;
        }

        if cmp.create_env_file {
            log.write_line("Writing .env file...");
            let env_parent = Path::new(&compose_file_path)
                .parent()
                .and_then(Path::to_str)
                .unwrap_or(&code_dir);
            let env_path = format!("{env_parent}/.env");
            let mut lines = vec![
                format!("APP_NAME={}", cmp.app_name),
                format!("COMPOSE_PROJECT_NAME={}", cmp.app_name),
            ];
            for (k, v) in &env_vars {
                lines.push(format!("{k}={v}"));
            }
            let content = lines.join("\n") + "\n";
            write_file_target(deps, target.as_ref(), &env_path, content.as_bytes(), true, &log)
                .await?;
        }

        // Swarm conflict check prior to compose/stack deploy (matches upstream compose.ts).
        check_swarm_conflicts(deps, target.as_ref(), &cmp.app_name, &log).await?;

        if cmp.compose_type == "stack" {
            log.write_line(&format!("Deploying Swarm stack {}...", cmp.app_name));
            let args = vec![
                "stack".to_owned(),
                "deploy".to_owned(),
                "-c".to_owned(),
                compose_file_path,
                cmp.app_name.clone(),
                "--prune".to_owned(),
                "--with-registry-auth".to_owned(),
            ];
            run_cli_target(deps, target.as_ref(), "docker", &args, &log).await?;
        } else {
            log.write_line(&format!("Deploying Docker Compose project {}...", cmp.app_name));
            let args = vec![
                "compose".to_owned(),
                "-p".to_owned(),
                cmp.app_name.clone(),
                "-f".to_owned(),
                compose_file_path,
                "up".to_owned(),
                "-d".to_owned(),
                "--remove-orphans".to_owned(),
            ];
            run_cli_target(deps, target.as_ref(), "docker", &args, &log).await?;
            if target.is_none() {
                ensure_local_traefik_connected(
                    deps,
                    &format!("{}_default", cmp.app_name),
                    &log,
                )
                .await;
            }
        }

        log.write_line("Compose deployment completed successfully.");
        Ok(())
    }
    .await;

    match deploy_result {
        Ok(()) => {
            if finish_deployment(&deps.pool, &deployment_id, "done", None).await {
                let _ = sqlx::query(
                    r#"UPDATE "compose" SET "composeStatus" = 'done'::"applicationStatus" WHERE "composeId" = $1"#,
                )
                .bind(&cmp.compose_id)
                .execute(&deps.pool)
                .await;
            }
            Ok(())
        }
        Err(err) => {
            let redacted = log.redact(&err);
            log.write_line(&format!("ERROR: {redacted}"));
            if finish_deployment(&deps.pool, &deployment_id, "error", Some(&redacted)).await {
                let _ = sqlx::query(
                    r#"UPDATE "compose" SET "composeStatus" = 'error'::"applicationStatus" WHERE "composeId" = $1"#,
                )
                .bind(&cmp.compose_id)
                .execute(&deps.pool)
                .await;
            }
            Err(redacted)
        }
    }
}

async fn check_swarm_conflicts(
    deps: &DeployerDeps,
    target: Option<&SshTarget>,
    app_name: &str,
    log: &LogSink,
) -> Result<(), String> {
    if let Some(ssh_target) = target {
        let q_app_arg = shell_quote(&format!("app={app_name}")).map_err(|e| e.to_string())?;
        let cmd = format!(
            r#"docker service ls --format '{{{{.Name}}}}' 2>/dev/null | awk -v {q_app_arg} '$1 == app {{ print $1 }}' || true"#
        );
        if let Ok(out) = deps.ssh.exec(ssh_target, &cmd).await {
            if out.stdout.lines().any(|line| line.trim() == app_name) {
                let msg = format!("Swarm service conflict detected: {app_name} already exists");
                log.write_line(&format!("ERROR: {msg}"));
                return Err(msg);
            }
        }
    } else if let Some(ref docker) = deps.docker {
        if let Ok(services) = docker.list_services().await {
            for svc in services {
                if let Some(name) = svc.spec.and_then(|s| s.name) {
                    if name == app_name {
                        let msg = format!(
                            "Swarm service conflict detected: {app_name} already exists"
                        );
                        log.write_line(&format!("ERROR: {msg}"));
                        return Err(msg);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Best-effort local Traefik bootstrap and network attachment for Compose deploys.
/// Reuses an existing `dogploy-traefik` or `dokploy-traefik` container so it never
/// conflicts with an existing reverse proxy on the host.
async fn ensure_local_traefik_connected(deps: &DeployerDeps, network: &str, log: &LogSink) {
    let check_running = |name: &str| {
        let name = name.to_owned();
        async move {
            tokio::process::Command::new("docker")
                .args(["inspect", "-f", "{{.State.Running}}", &name])
                .output()
                .await
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        }
    };

    let traefik_name = if let Some(state) = check_running("dokploy-traefik").await {
        if state != "true" {
            let _ = tokio::process::Command::new("docker")
                .args(["start", "dokploy-traefik"])
                .output()
                .await;
        }
        "dokploy-traefik"
    } else if let Some(state) = check_running("dogploy-traefik").await {
        if state != "true" {
            log.write_line("Starting dogploy-traefik...");
            let _ = tokio::process::Command::new("docker")
                .args(["start", "dogploy-traefik"])
                .output()
                .await;
        }
        "dogploy-traefik"
    } else {
        log.write_line("Starting dogploy-traefik on ports 80/443...");
        let dyn_dir = deps.paths.traefik_path().join("dynamic");
        let _ = std::fs::create_dir_all(&dyn_dir);
        let dyn_mount = format!("{}:/etc/traefik/dynamic:ro", dyn_dir.display());
        let out = tokio::process::Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                "dogploy-traefik",
                "--restart",
                "unless-stopped",
                "-p",
                "80:80",
                "-p",
                "443:443",
                "-e",
                "DOCKER_API_VERSION=1.44",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock:ro",
                "-v",
                &dyn_mount,
                "traefik:v3.6",
                "--providers.docker=true",
                "--providers.docker.exposedbydefault=false",
                "--providers.file.directory=/etc/traefik/dynamic",
                "--providers.file.watch=true",
                "--entrypoints.web.address=:80",
                "--entrypoints.websecure.address=:443",
            ])
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => "dogploy-traefik",
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                log.write_line(&format!(
                    "WARNING: could not auto-start dogploy-traefik: {}",
                    stderr.trim()
                ));
                return;
            }
            Err(err) => {
                log.write_line(&format!(
                    "WARNING: could not auto-start dogploy-traefik: {err}"
                ));
                return;
            }
        }
    };

    if let Ok(out) = tokio::process::Command::new("docker")
        .args(["network", "connect", network, traefik_name])
        .output()
        .await
    {
        if out.status.success() {
            log.write_line(&format!("Connected {traefik_name} to network {network}."));
        }
    }
}

/// Executes a single queued deployment job against local Docker/FS or remote SSH.
pub async fn process_job(deps: &DeployerDeps, job: &QueueJobSnapshot) -> Result<(), String> {
    match &job.data.target {
        DeploymentTarget::Application { application_id } => {
            run_application_job(deps, application_id, job).await
        }
        DeploymentTarget::Compose { compose_id } => run_compose_job(deps, compose_id, job).await,
    }
}

#[derive(Debug, Clone)]
struct ComposeDomainRow {
    host: String,
    https: bool,
    port: Option<i32>,
    path: String,
    service_name: String,
    certificate_type: String,
    custom_cert_resolver: Option<String>,
    custom_entrypoint: Option<String>,
    middlewares: Vec<String>,
    unique_config_key: i32,
}

async fn load_compose_domains(pool: &PgPool, compose_id: &str) -> Vec<ComposeDomainRow> {
    let rows = sqlx::query(
        r#"
        SELECT
            "host", "https", "port", COALESCE("path", '/') AS "path",
            COALESCE("serviceName", '') AS "serviceName",
            COALESCE("certificateType"::text, 'none') AS "certificateType",
            "customCertResolver", "customEntrypoint",
            COALESCE("middlewares", ARRAY[]::text[]) AS "middlewares",
            "uniqueConfigKey"
        FROM "domain"
        WHERE "composeId" = $1 AND "enabled" = true
        ORDER BY "uniqueConfigKey" ASC
        "#,
    )
    .bind(compose_id)
    .fetch_all(pool)
    .await;

    match rows {
        Ok(list) => list
            .into_iter()
            .filter_map(|r| {
                let host: String = r.try_get("host").ok()?;
                let service_name: String = r.try_get("serviceName").ok()?;
                if host.trim().is_empty() || service_name.trim().is_empty() {
                    return None;
                }
                Some(ComposeDomainRow {
                    host: host.trim().to_owned(),
                    https: r.try_get("https").unwrap_or(false),
                    port: r.try_get("port").ok().flatten(),
                    path: r
                        .try_get::<String, _>("path")
                        .ok()
                        .filter(|p| p.starts_with('/'))
                        .unwrap_or_else(|| "/".to_owned()),
                    service_name: service_name.trim().to_owned(),
                    certificate_type: r
                        .try_get("certificateType")
                        .unwrap_or_else(|_| "none".to_owned()),
                    custom_cert_resolver: r
                        .try_get::<Option<String>, _>("customCertResolver")
                        .ok()
                        .flatten()
                        .filter(|s| !s.trim().is_empty()),
                    custom_entrypoint: r
                        .try_get::<Option<String>, _>("customEntrypoint")
                        .ok()
                        .flatten()
                        .filter(|s| !s.trim().is_empty()),
                    middlewares: r
                        .try_get::<Vec<String>, _>("middlewares")
                        .unwrap_or_default(),
                    unique_config_key: r.try_get("uniqueConfigKey").unwrap_or(0),
                })
            })
            .collect(),
        Err(err) => {
            tracing::warn!(error = %err, compose_id = %compose_id, "failed to load compose domains");
            Vec::new()
        }
    }
}

fn sanitize_traefik_key(raw: &str) -> String {
    raw.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn insert_service_labels(
    svc_map: &mut serde_yaml_ng::Mapping,
    is_stack: bool,
    new_labels: Vec<(String, String)>,
) {
    use serde_yaml_ng::{Mapping, Value};

    let target_map = if is_stack {
        let deploy_key = Value::String("deploy".to_owned());
        if !svc_map.contains_key(&deploy_key) {
            svc_map.insert(deploy_key.clone(), Value::Mapping(Mapping::new()));
        }
        match svc_map.get_mut(&deploy_key) {
            Some(Value::Mapping(m)) => m,
            _ => return,
        }
    } else {
        svc_map
    };

    let labels_key = Value::String("labels".to_owned());
    match target_map.get_mut(&labels_key) {
        Some(Value::Mapping(map)) => {
            for (k, v) in new_labels {
                map.insert(Value::String(k), Value::String(v));
            }
        }
        Some(Value::Sequence(seq)) => {
            for (k, v) in new_labels {
                let prefix = format!("{k}=");
                seq.retain(|item| {
                    item.as_str()
                        .map(|s| !s.starts_with(&prefix))
                        .unwrap_or(true)
                });
                seq.push(Value::String(format!("{k}={v}")));
            }
        }
        _ => {
            let mut seq = Vec::with_capacity(new_labels.len());
            for (k, v) in new_labels {
                seq.push(Value::String(format!("{k}={v}")));
            }
            target_map.insert(labels_key, Value::Sequence(seq));
        }
    }
}

fn inject_compose_traefik_labels(
    yaml_str: &str,
    app_name: &str,
    compose_type: &str,
    domains: &[ComposeDomainRow],
) -> Result<(String, usize), String> {
    use serde_yaml_ng::Value;

    if domains.is_empty() {
        return Ok((yaml_str.to_owned(), 0));
    }

    let mut doc: Value =
        serde_yaml_ng::from_str(yaml_str).map_err(|e| format!("invalid compose YAML: {e}"))?;
    let Some(services) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_mut(Value::String("services".to_owned())))
        .and_then(Value::as_mapping_mut)
    else {
        return Ok((yaml_str.to_owned(), 0));
    };

    let is_stack = compose_type == "stack";
    let mut grouped: std::collections::BTreeMap<String, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    let mut injected_count = 0usize;

    for dom in domains {
        let svc_key = Value::String(dom.service_name.clone());
        if !services.contains_key(&svc_key) {
            continue;
        }
        let router = format!(
            "{}-{}-{}",
            sanitize_traefik_key(app_name),
            dom.unique_config_key,
            sanitize_traefik_key(&dom.service_name)
        );
        let rule = if dom.path == "/" {
            format!("Host(`{}`)", dom.host)
        } else {
            format!("Host(`{}`) && PathPrefix(`{}`)", dom.host, dom.path)
        };
        let http_ep = dom.custom_entrypoint.as_deref().unwrap_or("web");
        let https_ep = dom.custom_entrypoint.as_deref().unwrap_or("websecure");
        let mw_joined = if dom.middlewares.is_empty() {
            None
        } else {
            Some(dom.middlewares.join(","))
        };

        let entry = grouped.entry(dom.service_name.clone()).or_default();
        if entry.is_empty() {
            entry.push(("traefik.enable".to_owned(), "true".to_owned()));
        }

        if dom.https {
            let secure_router = format!("{router}-secure");
            entry.push((
                format!("traefik.http.routers.{secure_router}.rule"),
                rule.clone(),
            ));
            entry.push((
                format!("traefik.http.routers.{secure_router}.entrypoints"),
                https_ep.to_owned(),
            ));
            entry.push((
                format!("traefik.http.routers.{secure_router}.tls"),
                "true".to_owned(),
            ));
            entry.push((
                format!("traefik.http.routers.{secure_router}.service"),
                router.clone(),
            ));
            if dom.certificate_type == "letsencrypt" {
                entry.push((
                    format!("traefik.http.routers.{secure_router}.tls.certresolver"),
                    "letsencrypt".to_owned(),
                ));
            } else if dom.certificate_type == "custom" {
                if let Some(ref resolver) = dom.custom_cert_resolver {
                    entry.push((
                        format!("traefik.http.routers.{secure_router}.tls.certresolver"),
                        resolver.clone(),
                    ));
                }
            }
            if let Some(ref mw) = mw_joined {
                entry.push((
                    format!("traefik.http.routers.{secure_router}.middlewares"),
                    mw.clone(),
                ));
            }
        } else {
            entry.push((format!("traefik.http.routers.{router}.rule"), rule));
            entry.push((
                format!("traefik.http.routers.{router}.entrypoints"),
                http_ep.to_owned(),
            ));
            entry.push((
                format!("traefik.http.routers.{router}.service"),
                router.clone(),
            ));
            if let Some(ref mw) = mw_joined {
                entry.push((
                    format!("traefik.http.routers.{router}.middlewares"),
                    mw.clone(),
                ));
            }
        }

        if let Some(port) = dom.port.filter(|p| (1..=65535).contains(p)) {
            entry.push((
                format!("traefik.http.services.{router}.loadbalancer.server.port"),
                port.to_string(),
            ));
        }

        injected_count += 1;
    }

    if injected_count == 0 {
        return Ok((yaml_str.to_owned(), 0));
    }

    for (svc_name, labels) in grouped {
        if let Some(Value::Mapping(svc_map)) = services.get_mut(Value::String(svc_name)) {
            insert_service_labels(svc_map, is_stack, labels);
        }
    }

    let rendered =
        serde_yaml_ng::to_string(&doc).map_err(|e| format!("failed to serialize YAML: {e}"))?;
    Ok((rendered, injected_count))
}

#[cfg(test)]
mod compose_traefik_tests {
    use super::{inject_compose_traefik_labels, ComposeDomainRow};

    #[test]
    fn injects_http_traefik_labels_for_compose_service() {
        let yaml = r#"
services:
  9router:
    image: decolua/9router:0.5.59
    labels:
      - existing=true
"#;
        let domains = vec![ComposeDomainRow {
            host: "router.traefik.me".to_owned(),
            https: false,
            port: Some(20128),
            path: "/".to_owned(),
            service_name: "9router".to_owned(),
            certificate_type: "none".to_owned(),
            custom_cert_resolver: None,
            custom_entrypoint: None,
            middlewares: vec![],
            unique_config_key: 1,
        }];

        let (out, count) =
            inject_compose_traefik_labels(yaml, "my-9router", "docker-compose", &domains).unwrap();
        assert_eq!(count, 1);
        assert!(out.contains("existing=true"));
        assert!(out.contains("traefik.enable=true"));
        assert!(out.contains("traefik.http.routers.my-9router-1-9router.rule=Host(`router.traefik.me`)"));
        assert!(out.contains("traefik.http.routers.my-9router-1-9router.entrypoints=web"));
        assert!(out.contains("traefik.http.services.my-9router-1-9router.loadbalancer.server.port=20128"));
    }

    #[test]
    fn injects_https_stack_labels_under_deploy() {
        let yaml = r#"
services:
  web:
    image: nginx:alpine
"#;
        let domains = vec![ComposeDomainRow {
            host: "app.example.com".to_owned(),
            https: true,
            port: Some(80),
            path: "/api".to_owned(),
            service_name: "web".to_owned(),
            certificate_type: "letsencrypt".to_owned(),
            custom_cert_resolver: None,
            custom_entrypoint: None,
            middlewares: vec!["rate-limit@file".to_owned()],
            unique_config_key: 2,
        }];

        let (out, count) = inject_compose_traefik_labels(yaml, "my-app", "stack", &domains).unwrap();
        assert_eq!(count, 1);
        assert!(out.contains("deploy:"));
        assert!(out.contains("traefik.http.routers.my-app-2-web-secure.tls=true"));
        assert!(out.contains("traefik.http.routers.my-app-2-web-secure.tls.certresolver=letsencrypt"));
        assert!(out.contains("PathPrefix(`/api`)"));
        assert!(out.contains("middlewares=rate-limit@file"));
    }
}
