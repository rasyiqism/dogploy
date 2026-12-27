//! Port of upstream `docker` tRPC router (18 procedures).

use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{Duration, Utc};
use dogploy_runtime::SshTarget;
use dogploy_trpc::{TrpcError, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::api::context::{parse_input, require_permission, AppServices};
use crate::api::docker_resources::{
    authorize_docker, internal_err, quote_arg, run_local_docker, run_remote_cmd,
    run_remote_cmd_with_stdin, sanitize_error_message, CONTAINER_FILE_SIZE_LIMIT,
};

const LOCAL_READ_TIMEOUT: StdDuration = StdDuration::from_secs(30);

const MAX_UPLOAD_SIZE_BYTES: usize = 10 * 1024 * 1024;
const STACK_TASK_DIVIDER: &str = "__DOKPLOY_DIVIDER__";
const CONTAINER_LIST_FORMAT: &str = "CONTAINER ID : {{.ID}} | Name: {{.Names}} | Image: {{.Image}} | Ports: {{.Ports}} | State: {{.State}} | Status: {{.Status}}";
const CONTAINER_MATCH_FORMAT: &str =
    "CONTAINER ID : {{.ID}} | Name: {{.Names}} | State: {{.State}} | Status: {{.Status}}";
const CONTAINER_LABEL_FORMAT: &str =
    "CONTAINER ID : {{.ID}} | Name: {{.Names}} | State: {{.State}}";
const TASK_PS_FORMAT: &str = "CONTAINER ID : {{.ID}} | Name: {{.Name}} | State: {{.DesiredState}} | Node: {{.Node}} | CurrentState: {{.CurrentState}} | Error: {{.Error}}";

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerIdInput {
    container_id: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppLabelInput {
    app_name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppNameMatchInput {
    app_name: String,
    #[serde(default)]
    app_type: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppNameInput {
    app_name: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsInput {
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    minutes: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerHealthInput {
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    since_hours: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerPathInput {
    container_id: String,
    path: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WriteContainerFileInput {
    container_id: String,
    path: String,
    content: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadFileToContainerInput {
    container_id: String,
    #[serde(default)]
    file_name: Option<String>,
    content_base64: String,
    destination_path: String,
    #[serde(default)]
    server_id: Option<String>,
}

fn validate_identifier(value: &str, label: &str) -> Result<(), TrpcError> {
    if value.is_empty() || value.len() > 255 || value.starts_with('-') {
        return Err(TrpcError::bad_request(format!("Invalid {label}.")));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(TrpcError::bad_request(format!("Invalid {label}.")));
    }
    Ok(())
}

fn validate_container_path(path: &str, allow_root: bool) -> Result<(), TrpcError> {
    if path.is_empty() || path.len() > 4096 {
        return Err(TrpcError::bad_request("Invalid path."));
    }
    if path.contains('\0') || path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TrpcError::bad_request("Invalid control character in path."));
    }
    if !path.starts_with('/') {
        return Err(TrpcError::bad_request("Path must be absolute."));
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%00")
        || lower.contains("%2f..")
        || lower.contains("..%2f")
    {
        return Err(TrpcError::bad_request("Path traversal is not allowed."));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(TrpcError::bad_request("Path traversal is not allowed."));
    }
    if !allow_root && path.split('/').all(|seg| seg.is_empty() || seg == ".") {
        return Err(TrpcError::bad_request("Cannot delete the container root."));
    }
    Ok(())
}

fn validate_upload_destination(path: &str) -> Result<String, TrpcError> {
    if path.is_empty() || path.len() > 4096 {
        return Err(TrpcError::bad_request("Invalid destination path."));
    }
    let normalized = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    validate_container_path(&normalized, true)?;
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
    {
        return Err(TrpcError::bad_request(
            "Invalid destination path: only alphanumeric characters, dots, dashes, underscores, and forward slashes are allowed.",
        ));
    }
    Ok(normalized)
}

fn sanitize_temp_suffix(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "file".to_owned()
    } else {
        cleaned
    }
}

fn temp_file_path(prefix: &str, suffix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "/tmp/dogploy-{prefix}-{}-{nanos}-{suffix}",
        std::process::id()
    )
}

fn parse_pipe_fields(line: &str) -> Vec<&str> {
    line.split(" | ").collect()
}

fn parse_i64_value(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn decode_b64_utf8_lines(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let Ok(bytes) = BASE64.decode(s.trim()) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn build_health_script(since_hours: i64) -> String {
    format!(
        r#"
containerCount=$(docker ps -a -q 2>/dev/null | wc -l | tr -d ' ')
serviceCount=$(docker service ls --format '{{{{.Name}}}}' 2>/dev/null | wc -l | tr -d ' ')

memTotal=$(awk '/^MemTotal:/{{printf "%.0f", $2 * 1024}}' /proc/meminfo 2>/dev/null); [ -z "$memTotal" ] && memTotal=0
memUsed=$(awk '/^MemTotal:/{{t=$2}} /^MemAvailable:/{{a=$2; found=1}} END{{if (t && found) printf "%.0f", (t - a) * 1024}}' /proc/meminfo 2>/dev/null); [ -z "$memUsed" ] && memUsed=0
cpuCount=$(nproc 2>/dev/null); [ -z "$cpuCount" ] && cpuCount=0

inotifyMaxWatches=$(cat /proc/sys/fs/inotify/max_user_watches 2>/dev/null); [ -z "$inotifyMaxWatches" ] && inotifyMaxWatches=0
inotifyMaxInstances=$(cat /proc/sys/fs/inotify/max_user_instances 2>/dev/null); [ -z "$inotifyMaxInstances" ] && inotifyMaxInstances=0
inotifyMaxQueued=$(cat /proc/sys/fs/inotify/max_queued_events 2>/dev/null); [ -z "$inotifyMaxQueued" ] && inotifyMaxQueued=0
inotifyCurrentInstances=$(find /proc/*/fd -lname 'anon_inode:inotify*' 2>/dev/null | wc -l | tr -d ' ')
inotifyPersistedCount=$(grep -rl inotify /etc/sysctl.conf /etc/sysctl.d/ 2>/dev/null | wc -l | tr -d ' ')

diskTotal=$(df -B1 / 2>/dev/null | awk 'NR==2{{print $2}}'); [ -z "$diskTotal" ] && diskTotal=0
diskUsed=$(df -B1 / 2>/dev/null | awk 'NR==2{{print $3}}'); [ -z "$diskUsed" ] && diskUsed=0

networkCount=$(docker network ls -q 2>/dev/null | wc -l | tr -d ' ')
daemonConfigB64=$(docker info --format '{{{{json .DefaultAddressPools}}}}' 2>/dev/null | base64 2>/dev/null | tr -d '\n')

daemonLogsToEpoch=$(date +%s 2>/dev/null); [ -z "$daemonLogsToEpoch" ] && daemonLogsToEpoch=0
daemonLogsFromEpoch=$((daemonLogsToEpoch - {since_hours} * 3600))

daemonErrorsB64=$(journalctl -u docker --no-pager --since "{since_hours} hours ago" 2>/dev/null | grep -iE "inotify|too many open|cannot allocate|oom|conntrack|no space|pids.max|fork:|resource temporarily unavailable|could not find an available ip|no available ip|task allocation failure|address already in use" | tail -n 50 | base64 2>/dev/null | tr -d '\n')

printf '{{"containerCount":%s,"serviceCount":%s,"memTotalBytes":%s,"memUsedBytes":%s,"cpuCount":%s,"inotifyMaxWatches":%s,"inotifyMaxInstances":%s,"inotifyMaxQueuedEvents":%s,"inotifyCurrentInstances":%s,"inotifyPersistedCount":%s,"diskTotalBytes":%s,"diskUsedBytes":%s,"networkCount":%s,"daemonConfigBase64":"%s","daemonErrorsBase64":"%s","daemonLogsFromEpoch":%s,"daemonLogsToEpoch":%s}}' "$containerCount" "$serviceCount" "$memTotal" "$memUsed" "$cpuCount" "$inotifyMaxWatches" "$inotifyMaxInstances" "$inotifyMaxQueued" "$inotifyCurrentInstances" "$inotifyPersistedCount" "$diskTotal" "$diskUsed" "$networkCount" "$daemonConfigB64" "$daemonErrorsB64" "$daemonLogsFromEpoch" "$daemonLogsToEpoch"
"#
    )
}

async fn run_local_shell(script: &str) -> Result<String, TrpcError> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(script)
        .output()
        .await
        .map_err(|err| internal_err(format!("Failed to execute health script: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(internal_err(sanitize_error_message(stderr.trim())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn get_reservation_summary(
    services: &AppServices,
    org_id: &str,
    server_id: Option<&str>,
) -> Option<Value> {
    let app_rows = if let Some(sid) = server_id {
        sqlx::query(
            r#"
            SELECT a."memoryReservation", a."cpuReservation"
            FROM "application" a
            INNER JOIN "environment" e ON a."environmentId" = e."environmentId"
            INNER JOIN "project" p ON e."projectId" = p."projectId"
            WHERE p."organizationId" = $1 AND a."serverId" = $2
            "#,
        )
        .bind(org_id)
        .bind(sid)
        .fetch_all(&services.pool)
        .await
        .ok()?
    } else {
        sqlx::query(
            r#"
            SELECT a."memoryReservation", a."cpuReservation"
            FROM "application" a
            INNER JOIN "environment" e ON a."environmentId" = e."environmentId"
            INNER JOIN "project" p ON e."projectId" = p."projectId"
            WHERE p."organizationId" = $1 AND a."serverId" IS NULL
            "#,
        )
        .bind(org_id)
        .fetch_all(&services.pool)
        .await
        .ok()?
    };

    let mut memory_reserved_bytes: i64 = 0;
    let mut cpu_reserved_nano_cpus: i64 = 0;
    for row in &app_rows {
        let mem: Option<String> = row.try_get("memoryReservation").ok().flatten();
        if let Some(m) = mem {
            memory_reserved_bytes += m.trim().parse::<i64>().unwrap_or(0);
        }
        let cpu: Option<String> = row.try_get("cpuReservation").ok().flatten();
        if let Some(c) = cpu {
            cpu_reserved_nano_cpus += c.trim().parse::<i64>().unwrap_or(0);
        }
    }

    let compose_count: i64 = if let Some(sid) = server_id {
        sqlx::query_scalar(
            r#"
            SELECT COUNT(*)::bigint
            FROM "compose" c
            INNER JOIN "environment" e ON c."environmentId" = e."environmentId"
            INNER JOIN "project" p ON e."projectId" = p."projectId"
            WHERE p."organizationId" = $1 AND c."serverId" = $2
            "#,
        )
        .bind(org_id)
        .bind(sid)
        .fetch_one(&services.pool)
        .await
        .ok()?
    } else {
        sqlx::query_scalar(
            r#"
            SELECT COUNT(*)::bigint
            FROM "compose" c
            INNER JOIN "environment" e ON c."environmentId" = e."environmentId"
            INNER JOIN "project" p ON e."projectId" = p."projectId"
            WHERE p."organizationId" = $1 AND c."serverId" IS NULL
            "#,
        )
        .bind(org_id)
        .fetch_one(&services.pool)
        .await
        .ok()?
    };

    Some(json!({
        "memoryReservedBytes": memory_reserved_bytes,
        "cpuReservedNanoCpus": cpu_reserved_nano_cpus,
        "appCount": app_rows.len(),
        "unsupportedComposeCount": compose_count,
    }))
}

async fn run_lifecycle_cmd(
    services: &AppServices,
    target: Option<&SshTarget>,
    container_id: &str,
    subcommand: &[&str],
) -> Result<(), TrpcError> {
    match target {
        Some(ssh_target) => {
            let q_id = quote_arg(container_id, "container id")?;
            let cmd = format!("docker {} {q_id}", subcommand.join(" "));
            run_remote_cmd(services, ssh_target, &cmd).await?;
        }
        None => {
            let mut args: Vec<&str> = Vec::with_capacity(subcommand.len() + 1);
            args.extend_from_slice(subcommand);
            args.push(container_id);
            run_local_docker(&args, None).await?;
        }
    }
    Ok(())
}

async fn copy_bytes_into_container(
    services: &AppServices,
    target: Option<&SshTarget>,
    container_id: &str,
    dest_path: &str,
    bytes: &[u8],
    temp_prefix: &str,
    temp_suffix: &str,
) -> Result<(), TrpcError> {
    let temp_path = temp_file_path(temp_prefix, temp_suffix);
    let cp_target = format!("{container_id}:{dest_path}");

    match target {
        Some(ssh_target) => {
            let b64 = BASE64.encode(bytes);
            let q_tmp = quote_arg(&temp_path, "temp path")?;
            let q_dest = quote_arg(&cp_target, "container destination")?;
            let cmd = format!(
                "base64 -d > {q_tmp} && docker cp {q_tmp} {q_dest}; status=$?; rm -f {q_tmp}; exit $status"
            );
            run_remote_cmd_with_stdin(services, ssh_target, &cmd, b64.as_bytes()).await?;
        }
        None => {
            tokio::fs::write(&temp_path, bytes)
                .await
                .map_err(|err| internal_err(format!("Failed to write temp file: {err}")))?;
            let copy_res = run_local_docker(&["cp", &temp_path, &cp_target], None).await;
            let _ = tokio::fs::remove_file(&temp_path).await;
            copy_res?;
        }
    }
    Ok(())
}

fn empty_health_result(error: &str) -> Value {
    json!({
        "checkedAt": Utc::now().to_rfc3339(),
        "containers": { "containerCount": 0, "serviceCount": 0 },
        "resources": { "memTotalBytes": 0, "memUsedBytes": 0, "cpuCount": 0 },
        "inotify": {
            "maxWatches": 0,
            "maxInstances": 0,
            "maxQueuedEvents": 0,
            "currentInstances": 0,
            "persisted": false,
        },
        "disk": { "totalBytes": 0, "usedBytes": 0 },
        "dockerNetworks": { "count": 0, "addressPools": Value::Null, "usage": [] },
        "daemonErrors": [],
        "daemonLogsWindow": Value::Null,
        "reservation": Value::Null,
        "error": sanitize_error_message(error),
    })
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. docker.getContainers
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getContainers", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        let cmd = format!("docker ps -a --format '{CONTAINER_LIST_FORMAT}'");
                        run_remote_cmd(&svc, ssh_target, &cmd).await
                    }
                    None => {
                        run_local_docker(&["ps", "-a", "--format", CONTAINER_LIST_FORMAT], None)
                            .await
                    }
                };
                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let server_id_val = parsed.server_id.clone();
                let containers: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter_map(|line| {
                        let parts = parse_pipe_fields(line);
                        let container_id = parts
                            .first()
                            .map(|p| p.replace("CONTAINER ID : ", "").trim().to_owned())
                            .unwrap_or_else(|| "No container id".to_owned());
                        let name = parts
                            .get(1)
                            .map(|p| p.replace("Name: ", "").trim().to_owned())
                            .unwrap_or_else(|| "No container name".to_owned());
                        if name.contains("dokploy") && !name.contains("dokploy-agent") {
                            return None;
                        }
                        let image = parts
                            .get(2)
                            .map(|p| p.replace("Image: ", "").trim().to_owned())
                            .unwrap_or_else(|| "No image".to_owned());
                        let ports = parts
                            .get(3)
                            .map(|p| p.replace("Ports: ", "").trim().to_owned())
                            .unwrap_or_else(|| "No ports".to_owned());
                        let state = parts
                            .get(4)
                            .map(|p| p.replace("State: ", "").trim().to_owned())
                            .unwrap_or_else(|| "No state".to_owned());
                        let status = parts
                            .get(5)
                            .map(|p| p.replace("Status: ", "").trim().to_owned())
                            .unwrap_or_else(|| "No status".to_owned());
                        Some(json!({
                            "containerId": container_id,
                            "name": name,
                            "image": image,
                            "ports": ports,
                            "state": state,
                            "status": status,
                            "serverId": server_id_val,
                        }))
                    })
                    .collect();

                Ok(Value::Array(containers))
            }
        });
    }

    // 2. docker.getConfig
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getConfig", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerIdInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_id = quote_arg(&parsed.container_id, "container id")?;
                        let cmd = format!("docker inspect {q_id} --format='{{{{json .}}}}'");
                        run_remote_cmd(&svc, ssh_target, &cmd).await
                    }
                    None => {
                        run_local_docker(
                            &["inspect", &parsed.container_id, "--format={{json .}}"],
                            None,
                        )
                        .await
                    }
                };
                let Ok((stdout, _)) = res else {
                    return Ok(Value::Null);
                };
                Ok(serde_json::from_str::<Value>(stdout.trim()).unwrap_or(Value::Null))
            }
        });
    }

    // 3. docker.getContainersByAppLabel
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getContainersByAppLabel", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: AppLabelInput = parse_input(input)?;
                validate_identifier(&parsed.app_name, "app name")?;
                if parsed.kind != "standalone" && parsed.kind != "swarm" {
                    return Err(TrpcError::bad_request("Invalid container type."));
                }
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let filter = if parsed.kind == "swarm" {
                    format!("label=com.docker.swarm.service.name={}", parsed.app_name)
                } else {
                    format!("name={}", parsed.app_name)
                };

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_filter = quote_arg(&filter, "filter")?;
                        let cmd =
                            format!("docker ps --filter {q_filter} --format '{CONTAINER_LABEL_FORMAT}'");
                        run_remote_cmd(&svc, ssh_target, &cmd).await
                    }
                    None => {
                        run_local_docker(
                            &["ps", "--filter", &filter, "--format", CONTAINER_LABEL_FORMAT],
                            None,
                        )
                        .await
                    }
                };
                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let rows: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|line| {
                        let parts = parse_pipe_fields(line);
                        json!({
                            "containerId": parts.first().map(|p| p.replace("CONTAINER ID : ", "").trim().to_owned()).unwrap_or_default(),
                            "name": parts.get(1).map(|p| p.replace("Name: ", "").trim().to_owned()).unwrap_or_default(),
                            "state": parts.get(2).map(|p| p.replace("State: ", "").trim().to_owned()).unwrap_or_default(),
                        })
                    })
                    .collect();
                Ok(Value::Array(rows))
            }
        });
    }

    // 4. docker.getContainersByAppNameMatch
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getContainersByAppNameMatch", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: AppNameMatchInput = parse_input(input)?;
                validate_identifier(&parsed.app_name, "app name")?;
                if let Some(ref t) = parsed.app_type {
                    if t != "stack" && t != "docker-compose" {
                        return Err(TrpcError::bad_request("Invalid appType."));
                    }
                }
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                if parsed.app_type.as_deref() == Some("stack") {
                    let q_app = quote_arg(&parsed.app_name, "app name")?;
                    let tasks_cmd = format!(
                        "docker stack ps {q_app} --no-trunc --filter \"desired-state=running\" --format 'TASK : {{{{.ID}}}} | Name: {{{{.Name}}}} | Node: {{{{.Node}}}} | CurrentState: {{{{.CurrentState}}}} | Error: {{{{.Error}}}}'"
                    );
                    let inspect_cmd = format!(
                        "docker stack ps {q_app} -q --no-trunc --filter \"desired-state=running\" | xargs -r docker inspect --format '{{{{if .Status.ContainerStatus}}}}TASK : {{{{.ID}}}} | ContainerId: {{{{.Status.ContainerStatus.ContainerID}}}}{{{{end}}}}' 2>/dev/null"
                    );
                    let full_cmd = format!(
                        "{tasks_cmd} && echo \"{STACK_TASK_DIVIDER}\" && ({inspect_cmd} || true)"
                    );
                    let res = match target.as_ref() {
                        Some(ssh_target) => run_remote_cmd(&svc, ssh_target, &full_cmd).await,
                        None => run_local_shell(&full_cmd).await.map(|s| (s, String::new())),
                    };
                    let Ok((stdout, _)) = res else {
                        return Ok(json!([]));
                    };
                    let (tasks_sec, inspect_sec) = stdout
                        .split_once(STACK_TASK_DIVIDER)
                        .unwrap_or((&stdout, ""));
                    let mut id_by_task = std::collections::HashMap::new();
                    for line in inspect_sec.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        let parts = parse_pipe_fields(line);
                        if let (Some(t), Some(c)) = (parts.first(), parts.get(1)) {
                            let tid = t.replace("TASK : ", "").trim().to_owned();
                            let cid = c.replace("ContainerId: ", "").trim().to_owned();
                            if !tid.is_empty() && !cid.is_empty() {
                                id_by_task.insert(tid, cid);
                            }
                        }
                    }
                    let rows: Vec<Value> = tasks_sec
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(|line| {
                            let parts = parse_pipe_fields(line);
                            let task_id = parts.first().map(|p| p.replace("TASK : ", "").trim().to_owned()).unwrap_or_default();
                            let name = parts.get(1).map(|p| p.replace("Name: ", "").trim().to_owned()).unwrap_or_default();
                            let node = parts.get(2).map(|p| p.replace("Node: ", "").trim().to_owned()).unwrap_or_default();
                            let current_state = parts.get(3).map(|p| p.replace("CurrentState: ", "").trim().to_owned()).unwrap_or_default();
                            let error = parts.get(4).map(|p| p.trim_start_matches("Error:").trim().to_owned()).unwrap_or_default();
                            let full_cid = id_by_task.get(&task_id).cloned().unwrap_or_default();
                            let short_cid: String = full_cid.chars().take(12).collect();
                            let state = current_state
                                .split_whitespace()
                                .next()
                                .map(str::to_ascii_lowercase)
                                .unwrap_or_else(|| "No state".to_owned());
                            let status = if error.is_empty() {
                                current_state
                            } else {
                                format!("{current_state} ({error})")
                            };
                            json!({
                                "containerId": short_cid,
                                "name": format!("{name}.{task_id}"),
                                "node": node,
                                "state": state,
                                "status": status,
                            })
                        })
                        .collect();
                    return Ok(Value::Array(rows));
                }

                let res = if parsed.app_type.as_deref() == Some("docker-compose") {
                    let filter = format!("label=com.docker.compose.project={}", parsed.app_name);
                    match target.as_ref() {
                        Some(ssh_target) => {
                            let q_filter = quote_arg(&filter, "filter")?;
                            let cmd = format!(
                                "docker ps -a --format '{CONTAINER_MATCH_FORMAT}' --filter={q_filter}"
                            );
                            run_remote_cmd(&svc, ssh_target, &cmd).await
                        }
                        None => {
                            run_local_docker(
                                &[
                                    "ps",
                                    "-a",
                                    "--format",
                                    CONTAINER_MATCH_FORMAT,
                                    "--filter",
                                    &filter,
                                ],
                                None,
                            )
                            .await
                        }
                    }
                } else {
                    let pattern = format!("^.*Name: {}", parsed.app_name);
                    let q_pattern = quote_arg(&pattern, "pattern")?;
                    let cmd = format!(
                        "docker ps -a --format '{CONTAINER_MATCH_FORMAT}' | grep -E -- {q_pattern}"
                    );
                    match target.as_ref() {
                        Some(ssh_target) => run_remote_cmd(&svc, ssh_target, &cmd).await,
                        None => run_local_shell(&cmd).await.map(|s| (s, String::new())),
                    }
                };

                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let rows: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|line| {
                        let parts = parse_pipe_fields(line);
                        json!({
                            "containerId": parts.first().map(|p| p.replace("CONTAINER ID : ", "").trim().to_owned()).unwrap_or_default(),
                            "name": parts.get(1).map(|p| p.replace("Name: ", "").trim().to_owned()).unwrap_or_default(),
                            "state": parts.get(2).map(|p| p.replace("State: ", "").trim().to_owned()).unwrap_or_default(),
                            "status": parts.get(3).map(|p| p.replace("Status: ", "").trim().to_owned()).unwrap_or_default(),
                        })
                    })
                    .collect();
                Ok(Value::Array(rows))
            }
        });
    }

    // 5. docker.getStackContainersByAppName
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getStackContainersByAppName", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: AppNameInput = parse_input(input)?;
                validate_identifier(&parsed.app_name, "app name")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_app = quote_arg(&parsed.app_name, "app name")?;
                        let cmd = format!(
                            "docker stack ps {q_app} --no-trunc --format '{TASK_PS_FORMAT}'"
                        );
                        run_remote_cmd(&svc, ssh_target, &cmd).await
                    }
                    None => {
                        run_local_docker(
                            &[
                                "stack",
                                "ps",
                                &parsed.app_name,
                                "--no-trunc",
                                "--format",
                                TASK_PS_FORMAT,
                            ],
                            None,
                        )
                        .await
                    }
                };
                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let rows: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|line| {
                        let parts = parse_pipe_fields(line);
                        json!({
                            "containerId": parts.first().map(|p| p.replace("CONTAINER ID : ", "").trim().to_owned()).unwrap_or_default(),
                            "name": parts.get(1).map(|p| p.replace("Name: ", "").trim().to_owned()).unwrap_or_default(),
                            "state": parts.get(2).map(|p| p.replace("State: ", "").trim().to_ascii_lowercase()).unwrap_or_default(),
                            "node": parts.get(3).map(|p| p.replace("Node: ", "").trim().to_owned()).unwrap_or_default(),
                            "currentState": parts.get(4).map(|p| p.replace("CurrentState: ", "").trim().to_owned()).unwrap_or_default(),
                            "error": parts.get(5).map(|p| p.trim_start_matches("Error:").trim().to_owned()).unwrap_or_default(),
                        })
                    })
                    .collect();
                Ok(Value::Array(rows))
            }
        });
    }

    // 6. docker.getServiceContainersByAppName
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getServiceContainersByAppName", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: AppNameInput = parse_input(input)?;
                validate_identifier(&parsed.app_name, "app name")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_app = quote_arg(&parsed.app_name, "app name")?;
                        let cmd = format!(
                            "docker service ps {q_app} --no-trunc --format '{TASK_PS_FORMAT}'"
                        );
                        run_remote_cmd(&svc, ssh_target, &cmd).await
                    }
                    None => {
                        run_local_docker(
                            &[
                                "service",
                                "ps",
                                &parsed.app_name,
                                "--no-trunc",
                                "--format",
                                TASK_PS_FORMAT,
                            ],
                            None,
                        )
                        .await
                    }
                };
                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let rows: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|line| {
                        let parts = parse_pipe_fields(line);
                        json!({
                            "containerId": parts.first().map(|p| p.replace("CONTAINER ID : ", "").trim().to_owned()).unwrap_or_default(),
                            "name": parts.get(1).map(|p| p.replace("Name: ", "").trim().to_owned()).unwrap_or_default(),
                            "state": parts.get(2).map(|p| p.replace("State: ", "").trim().to_ascii_lowercase()).unwrap_or_default(),
                            "node": parts.get(3).map(|p| p.replace("Node: ", "").trim().to_owned()).unwrap_or_default(),
                            "currentState": parts.get(4).map(|p| p.replace("CurrentState: ", "").trim().to_owned()).unwrap_or_default(),
                            "error": parts.get(5).map(|p| p.trim_start_matches("Error:").trim().to_owned()).unwrap_or_default(),
                        })
                    })
                    .collect();
                Ok(Value::Array(rows))
            }
        });
    }

    // 7. docker.getEvents
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getEvents", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: EventsInput = parse_input(input).unwrap_or(EventsInput {
                    server_id: None,
                    minutes: None,
                });
                let minutes = parsed.minutes.unwrap_or(15);
                if !(1..=1440).contains(&minutes) {
                    return Err(TrpcError::bad_request(
                        "minutes must be between 1 and 1440.",
                    ));
                }
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let until = Utc::now();
                let since = until - Duration::minutes(minutes);
                let since_iso = since.to_rfc3339();
                let until_iso = until.to_rfc3339();

                let (stdout, _) = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_since = quote_arg(&since_iso, "since")?;
                        let q_until = quote_arg(&until_iso, "until")?;
                        let cmd = format!(
                            "docker events --since {q_since} --until {q_until} --format '{{{{json .}}}}'"
                        );
                        run_remote_cmd(&svc, ssh_target, &cmd).await?
                    }
                    None => {
                        run_local_docker(
                            &[
                                "events",
                                "--since",
                                &since_iso,
                                "--until",
                                &until_iso,
                                "--format",
                                "{{json .}}",
                            ],
                            None,
                        )
                        .await?
                    }
                };

                let mut events: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .collect();
                events.reverse();

                Ok(json!({
                    "events": events,
                    "fetchedAt": until_iso,
                }))
            }
        });
    }

    // 8. docker.getServerHealth
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.getServerHealth", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerHealthInput = parse_input(input).unwrap_or(ServerHealthInput {
                    server_id: None,
                    since_hours: None,
                });
                let hours = parsed.since_hours.unwrap_or(24);
                if !(1..=168).contains(&hours) {
                    return Err(TrpcError::bad_request(
                        "sinceHours must be between 1 and 168.",
                    ));
                }
                let (_session, perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                require_permission(&perms, "server", "read")?;

                let script = build_health_script(hours);
                let stdout = match target.as_ref() {
                    Some(ssh_target) => match run_remote_cmd(&svc, ssh_target, &script).await {
                        Ok((out, _)) => out,
                        Err(err) => return Ok(empty_health_result(&err.message)),
                    },
                    None => match run_local_shell(&script).await {
                        Ok(out) => out,
                        Err(err) => return Ok(empty_health_result(&err.message)),
                    },
                };

                let Ok(raw) = serde_json::from_str::<Value>(stdout.trim()) else {
                    return Ok(empty_health_result("Could not parse server health output"));
                };

                let address_pools = raw
                    .get("daemonConfigBase64")
                    .and_then(Value::as_str)
                    .and_then(|s| BASE64.decode(s.trim()).ok())
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| serde_json::from_str::<Value>(t.trim()).ok())
                    .unwrap_or(Value::Null);

                let daemon_errors = decode_b64_utf8_lines(
                    raw.get("daemonErrorsBase64").and_then(Value::as_str),
                );
                let from_epoch = parse_i64_value(raw.get("daemonLogsFromEpoch"));
                let to_epoch = parse_i64_value(raw.get("daemonLogsToEpoch"));
                let daemon_logs_window = if to_epoch > 0 {
                    json!({ "fromEpoch": from_epoch, "toEpoch": to_epoch })
                } else {
                    Value::Null
                };

                let reservation = get_reservation_summary(
                    &svc,
                    &perms.organization_id,
                    parsed.server_id.as_deref(),
                )
                .await
                .unwrap_or(Value::Null);

                Ok(json!({
                    "checkedAt": Utc::now().to_rfc3339(),
                    "containers": {
                        "containerCount": parse_i64_value(raw.get("containerCount")),
                        "serviceCount": parse_i64_value(raw.get("serviceCount")),
                    },
                    "resources": {
                        "memTotalBytes": parse_i64_value(raw.get("memTotalBytes")),
                        "memUsedBytes": parse_i64_value(raw.get("memUsedBytes")),
                        "cpuCount": parse_i64_value(raw.get("cpuCount")),
                    },
                    "inotify": {
                        "maxWatches": parse_i64_value(raw.get("inotifyMaxWatches")),
                        "maxInstances": parse_i64_value(raw.get("inotifyMaxInstances")),
                        "maxQueuedEvents": parse_i64_value(raw.get("inotifyMaxQueuedEvents")),
                        "currentInstances": parse_i64_value(raw.get("inotifyCurrentInstances")),
                        "persisted": parse_i64_value(raw.get("inotifyPersistedCount")) > 0,
                    },
                    "disk": {
                        "totalBytes": parse_i64_value(raw.get("diskTotalBytes")),
                        "usedBytes": parse_i64_value(raw.get("diskUsedBytes")),
                    },
                    "dockerNetworks": {
                        "count": parse_i64_value(raw.get("networkCount")),
                        "addressPools": address_pools,
                        "usage": [],
                    },
                    "daemonErrors": daemon_errors,
                    "daemonLogsWindow": daemon_logs_window,
                    "reservation": reservation,
                }))
            }
        });
    }

    // 9. docker.startContainer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.startContainer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerIdInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                run_lifecycle_cmd(&svc, target.as_ref(), &parsed.container_id, &["container", "start"]).await?;
                Ok(Value::Null)
            }
        });
    }

    // 10. docker.stopContainer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.stopContainer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerIdInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                run_lifecycle_cmd(&svc, target.as_ref(), &parsed.container_id, &["container", "stop"]).await?;
                Ok(Value::Null)
            }
        });
    }

    // 11. docker.restartContainer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.restartContainer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerIdInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                run_lifecycle_cmd(&svc, target.as_ref(), &parsed.container_id, &["container", "restart"]).await?;
                Ok(Value::Null)
            }
        });
    }

    // 12. docker.killContainer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.killContainer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerIdInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                run_lifecycle_cmd(&svc, target.as_ref(), &parsed.container_id, &["container", "kill"]).await?;
                Ok(Value::Null)
            }
        });
    }

    // 13. docker.removeContainer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.removeContainer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerIdInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                run_lifecycle_cmd(&svc, target.as_ref(), &parsed.container_id, &["rm", "-f"]).await?;
                Ok(Value::Null)
            }
        });
    }

    // 14. docker.listContainerFiles
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.listContainerFiles", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerPathInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                validate_container_path(&parsed.path, true)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let (stdout, _) = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_id = quote_arg(&parsed.container_id, "container id")?;
                        let q_path = quote_arg(&parsed.path, "path")?;
                        let cmd = format!("docker exec {q_id} ls -1Ap {q_path}");
                        run_remote_cmd(&svc, ssh_target, &cmd).await?
                    }
                    None => {
                        run_local_docker(
                            &["exec", &parsed.container_id, "ls", "-1Ap", &parsed.path],
                            None,
                        )
                        .await?
                    }
                };

                let mut entries: Vec<(bool, String)> = stdout
                    .lines()
                    .filter(|l| !l.is_empty())
                    .map(|entry| {
                        let is_dir = entry.ends_with('/');
                        let name = entry.strip_suffix('/').unwrap_or(entry).to_owned();
                        (is_dir, name)
                    })
                    .collect();
                entries.sort_by(|a, b| match (a.0, b.0) {
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    _ => a.1.cmp(&b.1),
                });

                let result: Vec<Value> = entries
                    .into_iter()
                    .map(|(is_dir, name)| json!({ "name": name, "isDirectory": is_dir }))
                    .collect();
                Ok(Value::Array(result))
            }
        });
    }

    // 15. docker.readContainerFile
    {
        let svc = Arc::clone(&services);
        router.register_query("docker.readContainerFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerPathInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                validate_container_path(&parsed.path, true)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let raw_bytes: Vec<u8> = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_id = quote_arg(&parsed.container_id, "container id")?;
                        let q_path = quote_arg(&parsed.path, "path")?;
                        let limit = CONTAINER_FILE_SIZE_LIMIT + 1;
                        let cmd = format!(
                            "docker exec {q_id} cat {q_path} | head -c {limit} | base64 | tr -d '\\n'"
                        );
                        let (stdout, stderr) = run_remote_cmd(&svc, ssh_target, &cmd).await?;
                        if !stderr.is_empty() && stdout.is_empty() {
                            return Err(internal_err(sanitize_error_message(&stderr)));
                        }
                        BASE64.decode(stdout.trim()).map_err(|err| {
                            internal_err(format!("Failed to decode file content: {err}"))
                        })?
                    }
                    None => {
                        let limit = (CONTAINER_FILE_SIZE_LIMIT + 1) as u64;
                        let mut child = Command::new("docker")
                            .args(["exec", &parsed.container_id, "cat", &parsed.path])
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped())
                            .kill_on_drop(true)
                            .spawn()
                            .map_err(|err| {
                                internal_err(format!("Failed to execute docker: {err}"))
                            })?;
                        let stdout_pipe = child
                            .stdout
                            .take()
                            .ok_or_else(|| internal_err("Failed to capture docker stdout"))?;
                        let stderr_pipe = child.stderr.take();
                        let read_res = tokio::time::timeout(LOCAL_READ_TIMEOUT, async {
                            let mut buf = Vec::new();
                            stdout_pipe
                                .take(limit)
                                .read_to_end(&mut buf)
                                .await
                                .map_err(|err| {
                                    internal_err(format!("Failed to read docker stdout: {err}"))
                                })?;
                            let status = if buf.len() as u64 >= limit {
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                None
                            } else {
                                Some(child.wait().await.map_err(|err| {
                                    internal_err(format!("Failed waiting for docker: {err}"))
                                })?)
                            };
                            let mut stderr_buf = Vec::new();
                            if let Some(se) = stderr_pipe {
                                let _ = se.take(8192).read_to_end(&mut stderr_buf).await;
                            }
                            Ok::<_, TrpcError>((buf, status, stderr_buf))
                        })
                        .await
                        .map_err(|_| internal_err("Docker command timed out"))??;
                        let (bytes, status, stderr_buf) = read_res;
                        if let Some(st) = status {
                            if !st.success() {
                                let code = st.code().unwrap_or(-1);
                                let stderr = String::from_utf8_lossy(&stderr_buf);
                                return Err(internal_err(sanitize_error_message(&format!(
                                    "Docker command failed (exit {code}): {}",
                                    stderr.trim()
                                ))));
                            }
                        }
                        bytes
                    }
                };

                let truncated = raw_bytes.len() > CONTAINER_FILE_SIZE_LIMIT;
                let slice = if truncated {
                    &raw_bytes[..CONTAINER_FILE_SIZE_LIMIT]
                } else {
                    &raw_bytes[..]
                };
                Ok(json!({
                    "content": BASE64.encode(slice),
                    "truncated": truncated,
                }))
            }
        });
    }

    // 16. docker.writeContainerFile
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.writeContainerFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: WriteContainerFileInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                validate_container_path(&parsed.path, true)?;
                if parsed.content.len() > CONTAINER_FILE_SIZE_LIMIT {
                    return Err(TrpcError::bad_request(
                        "File is too large to save from the editor (max 512KB).",
                    ));
                }
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                copy_bytes_into_container(
                    &svc,
                    target.as_ref(),
                    &parsed.container_id,
                    &parsed.path,
                    parsed.content.as_bytes(),
                    "edit",
                    "txt",
                )
                .await?;
                Ok(Value::Null)
            }
        });
    }

    // 17. docker.deleteContainerFile
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.deleteContainerFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerPathInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                validate_container_path(&parsed.path, false)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                match target.as_ref() {
                    Some(ssh_target) => {
                        let q_id = quote_arg(&parsed.container_id, "container id")?;
                        let q_path = quote_arg(&parsed.path, "path")?;
                        let cmd = format!("docker exec {q_id} rm -rf {q_path}");
                        run_remote_cmd(&svc, ssh_target, &cmd).await?;
                    }
                    None => {
                        run_local_docker(
                            &["exec", &parsed.container_id, "rm", "-rf", &parsed.path],
                            None,
                        )
                        .await?;
                    }
                }
                Ok(Value::Null)
            }
        });
    }

    // 18. docker.uploadFileToContainer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("docker.uploadFileToContainer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: UploadFileToContainerInput = parse_input(input)?;
                validate_identifier(&parsed.container_id, "container id")?;
                let dest = validate_upload_destination(&parsed.destination_path)?;
                let bytes = BASE64
                    .decode(parsed.content_base64.trim())
                    .map_err(|_| TrpcError::bad_request("Invalid base64 file content."))?;
                if bytes.len() > MAX_UPLOAD_SIZE_BYTES {
                    return Err(TrpcError::bad_request("File exceeds maximum upload size (10MB)."));
                }
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let suffix = sanitize_temp_suffix(parsed.file_name.as_deref().unwrap_or("upload"));
                copy_bytes_into_container(
                    &svc,
                    target.as_ref(),
                    &parsed.container_id,
                    &dest,
                    &bytes,
                    "upload",
                    &suffix,
                )
                .await?;
                Ok(json!({
                    "success": true,
                    "message": "File uploaded successfully",
                }))
            }
        });
    }
}
