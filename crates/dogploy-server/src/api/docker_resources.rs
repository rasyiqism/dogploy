//! Port of upstream `dockerImage` (3), `dockerVolume` (8), and `dockerDiskUsage` (3)
//! tRPC routers — 14 procedures total.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use dogploy_auth::{can_access_server, AuthSession, MemberPermissions};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcContext, TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};

const VOLUME_MOUNT: &str = "/__volume";
pub(super) const CONTAINER_FILE_SIZE_LIMIT: usize = 512 * 1024;
const LOCAL_CMD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageConfigInput {
    image_ref: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveImageInput {
    repository: String,
    tag: String,
    id: String,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VolumeNameInput {
    volume_name: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VolumePathInput {
    volume_name: String,
    path: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WriteVolumeFileInput {
    volume_name: String,
    path: String,
    content: String,
    #[serde(default)]
    server_id: Option<String>,
}

fn normalize_server_id(server_id: Option<&str>) -> Option<&str> {
    server_id.filter(|s| !s.is_empty() && *s != "none")
}

fn validate_volume_name(name: &str) -> Result<(), TrpcError> {
    if name.is_empty() || name.len() > 255 || name.starts_with('-') {
        return Err(TrpcError::bad_request("Invalid volume name."));
    }
    if name.contains('\0')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(TrpcError::bad_request("Invalid volume name."));
    }
    Ok(())
}

fn validate_volume_path(path: &str, allow_root: bool) -> Result<(), TrpcError> {
    if path.is_empty() || path.len() > 4096 {
        return Err(TrpcError::bad_request("Invalid path."));
    }
    if path.contains('\0') {
        return Err(TrpcError::bad_request("Path must not contain NUL bytes."));
    }
    if !path.starts_with('/') {
        return Err(TrpcError::bad_request("Path must be absolute."));
    }

    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e%2e")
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
        return Err(TrpcError::bad_request("Cannot delete the volume root."));
    }

    Ok(())
}

pub(super) fn sanitize_error_message(msg: &str) -> String {
    let mut cleaned = msg.to_owned();
    if let Some(idx) = cleaned.find("enc:v1:") {
        cleaned.truncate(idx);
        cleaned.push_str("[redacted]");
    }
    if cleaned.contains("BEGIN OPENSSH PRIVATE KEY") || cleaned.contains("BEGIN PRIVATE KEY") {
        return "Remote command failed".to_owned();
    }
    cleaned
}

pub(super) fn internal_err(msg: impl Into<String>) -> TrpcError {
    TrpcError::new(TrpcErrorCode::InternalServerError, msg)
}

pub(super) fn quote_arg(value: &str, label: &str) -> Result<String, TrpcError> {
    shell_quote(value).map_err(|_| TrpcError::bad_request(format!("Invalid {label}")))
}

async fn load_authorized_ssh_target(
    services: &AppServices,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<SshTarget, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            s."serverId",
            s."organizationId",
            s."ipAddress",
            s."port",
            s."username",
            k."privateKey" AS private_key
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };

    let server_org_id: String = row.get("organizationId");
    if server_org_id != perms.organization_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

    if !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

    let encrypted_key: Option<String> = row.get("private_key");
    let Some(encrypted_key) = encrypted_key.filter(|k| !k.is_empty()) else {
        return Err(TrpcError::bad_request("Server has no SSH key configured"));
    };

    let private_key_pem = services
        .cipher
        .decrypt(&encrypted_key)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt server SSH key"))?;

    let port_i32: i32 = row.get("port");
    let port =
        u16::try_from(port_i32).map_err(|_| TrpcError::bad_request("Invalid server SSH port"))?;

    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

/// Authorizes Docker access (`docker:read`) AND server access (`organizationId` +
/// `accessedServers`) **before** any Docker or SSH command executes.
pub(super) async fn authorize_docker(
    services: &AppServices,
    ctx: &TrpcContext,
    server_id: Option<&str>,
) -> Result<(AuthSession, MemberPermissions, Option<SshTarget>), TrpcError> {
    let (session, _org_id, perms) = require_org_ctx(services, ctx).await?;
    require_permission(&perms, "docker", "read")?;
    let target = match normalize_server_id(server_id) {
        Some(sid) => Some(load_authorized_ssh_target(services, &perms, sid).await?),
        None => None,
    };
    Ok((session, perms, target))
}

pub(super) async fn run_local_docker_bytes(
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<(Vec<u8>, String), TrpcError> {
    let mut cmd = Command::new("docker");
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| internal_err(format!("Failed to execute docker: {err}")))?;

    let output = tokio::time::timeout(LOCAL_CMD_TIMEOUT, async {
        if let Some(bytes) = stdin_bytes {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(bytes)
                    .await
                    .map_err(|err| internal_err(format!("Failed to write docker stdin: {err}")))?;
                stdin
                    .shutdown()
                    .await
                    .map_err(|err| internal_err(format!("Failed to close docker stdin: {err}")))?;
                drop(stdin);
            }
        }
        child
            .wait_with_output()
            .await
            .map_err(|err| internal_err(format!("Failed waiting for docker: {err}")))
    })
    .await
    .map_err(|_| internal_err("Docker command timed out"))??;

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        return Err(internal_err(sanitize_error_message(&format!(
            "Docker command failed (exit {code}): {}",
            stderr.trim()
        ))));
    }
    Ok((output.stdout, stderr))
}

pub(super) async fn run_local_docker(
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<(String, String), TrpcError> {
    let (stdout, stderr) = run_local_docker_bytes(args, stdin_bytes).await?;
    Ok((String::from_utf8_lossy(&stdout).into_owned(), stderr))
}

pub(super) async fn run_remote_cmd_with_stdin(
    services: &AppServices,
    target: &SshTarget,
    command: &str,
    stdin_bytes: &[u8],
) -> Result<(String, String), TrpcError> {
    let output = services
        .ssh
        .exec_with_stdin(target, command, stdin_bytes)
        .await
        .map_err(|err| internal_err(sanitize_error_message(&err.to_string())))?;
    if output.exit_code != 0 {
        return Err(internal_err(sanitize_error_message(&format!(
            "Docker command failed (exit {}): {}",
            output.exit_code,
            output.stderr.trim()
        ))));
    }
    Ok((output.stdout, output.stderr))
}

pub(super) async fn run_remote_cmd(
    services: &AppServices,
    target: &SshTarget,
    command: &str,
) -> Result<(String, String), TrpcError> {
    let output = services
        .ssh
        .exec(target, command)
        .await
        .map_err(|err| internal_err(sanitize_error_message(&err.to_string())))?;
    if output.exit_code != 0 {
        return Err(internal_err(sanitize_error_message(&format!(
            "Docker command failed (exit {}): {}",
            output.exit_code,
            output.stderr.trim()
        ))));
    }
    Ok((output.stdout, output.stderr))
}

fn parse_size_to_bytes(size: &str) -> i64 {
    let trimmed = size.trim();
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let (num_str, unit_raw) = trimmed.split_at(split_idx);
    let Ok(val) = num_str.trim().parse::<f64>() else {
        return 0;
    };
    let mult: f64 = match unit_raw.trim().to_ascii_uppercase().as_str() {
        "B" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0_f64.powi(2),
        "GB" => 1024.0_f64.powi(3),
        "TB" => 1024.0_f64.powi(4),
        _ => return 0,
    };
    (val * mult) as i64
}

async fn get_image_config_impl(
    services: &AppServices,
    target: Option<&SshTarget>,
    image_ref: &str,
) -> Result<Value, TrpcError> {
    if image_ref.is_empty() || image_ref.contains('\0') || image_ref.starts_with('-') {
        return Err(TrpcError::bad_request("Invalid image reference"));
    }

    let (stdout, _) = match target {
        Some(ssh_target) => {
            let quoted = quote_arg(image_ref, "image reference")?;
            let cmd = format!("docker image inspect {quoted}");
            run_remote_cmd(services, ssh_target, &cmd).await?
        }
        None => run_local_docker(&["image", "inspect", image_ref], None).await?,
    };

    let parsed: Value = serde_json::from_str(stdout.trim())
        .map_err(|err| internal_err(format!("Failed to parse image config: {err}")))?;
    Ok(parsed
        .as_array()
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null))
}

async fn find_stored_image_reference(
    services: &AppServices,
    target: Option<&SshTarget>,
    reference: &str,
    id: &str,
) -> Result<String, TrpcError> {
    let config = get_image_config_impl(services, target, id).await?;
    let repo_tags = config
        .get("RepoTags")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let tags: Vec<&str> = repo_tags.iter().filter_map(Value::as_str).collect();
    if tags.contains(&reference) {
        return Ok(reference.to_owned());
    }
    let prefix = format!("{reference}@");
    if let Some(pinned) = tags.iter().find(|name| name.starts_with(&prefix)) {
        return Ok((*pinned).to_owned());
    }
    Ok(reference.to_owned())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // ── dockerImage (3) ─────────────────────────────────────────────────────

    // 1. dockerImage.getImages
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerImage.getImages", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        run_remote_cmd(&svc, ssh_target, "docker images --format '{{json .}}'")
                            .await
                    }
                    None => {
                        run_local_docker(&["images", "--format", "{{json .}}"], None).await
                    }
                };

                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let images: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .collect();
                Ok(Value::Array(images))
            }
        });
    }

    // 2. dockerImage.getImageConfig
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerImage.getImageConfig", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ImageConfigInput = parse_input(input)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                get_image_config_impl(&svc, target.as_ref(), &parsed.image_ref).await
            }
        });
    }

    // 3. dockerImage.removeImage
    {
        let svc = Arc::clone(&services);
        router.register_mutation("dockerImage.removeImage", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: RemoveImageInput = parse_input(input)?;
                if parsed.id.is_empty() || parsed.id.contains('\0') || parsed.id.starts_with('-') {
                    return Err(TrpcError::bad_request("Invalid image id"));
                }
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let has_tagged = !parsed.repository.is_empty()
                    && !parsed.tag.is_empty()
                    && parsed.repository != "<none>"
                    && parsed.tag != "<none>";
                let reference = if has_tagged {
                    let combined = format!("{}:{}", parsed.repository, parsed.tag);
                    find_stored_image_reference(&svc, target.as_ref(), &combined, &parsed.id)
                        .await?
                } else {
                    parsed.id.clone()
                };

                let force = parsed.force.unwrap_or(false);
                match target.as_ref() {
                    Some(ssh_target) => {
                        let quoted_ref = quote_arg(&reference, "image reference")?;
                        let cmd = if force {
                            format!("docker rmi -f {quoted_ref}")
                        } else {
                            format!("docker rmi {quoted_ref}")
                        };
                        run_remote_cmd(&svc, ssh_target, &cmd).await?;
                    }
                    None => {
                        if force {
                            run_local_docker(&["rmi", "-f", &reference], None).await?;
                        } else {
                            run_local_docker(&["rmi", &reference], None).await?;
                        }
                    }
                }
                Ok(Value::Null)
            }
        });
    }

    // ── dockerVolume (8) ────────────────────────────────────────────────────

    // 4. dockerVolume.getVolumes
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerVolume.getVolumes", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        run_remote_cmd(&svc, ssh_target, "docker volume ls --format '{{json .}}'")
                            .await
                    }
                    None => {
                        run_local_docker(&["volume", "ls", "--format", "{{json .}}"], None).await
                    }
                };

                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };

                let volumes: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .collect();
                Ok(Value::Array(volumes))
            }
        });
    }

    // 5. dockerVolume.getVolumesSize
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerVolume.getVolumesSize", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        run_remote_cmd(
                            &svc,
                            ssh_target,
                            "docker system df -v --format '{{json .}}'",
                        )
                        .await
                    }
                    None => {
                        run_local_docker(&["system", "df", "-v", "--format", "{{json .}}"], None)
                            .await
                    }
                };

                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };
                let Ok(disk_usage) = serde_json::from_str::<Value>(stdout.trim()) else {
                    return Ok(json!([]));
                };

                let items: Vec<Value> = disk_usage
                    .get("Volumes")
                    .and_then(Value::as_array)
                    .map(|vols| {
                        vols.iter()
                            .filter_map(|v| {
                                let name = v.get("Name").and_then(Value::as_str)?;
                                if name.is_empty() {
                                    return None;
                                }
                                let size = v.get("Size").cloned().unwrap_or(Value::Null);
                                Some(json!({ "name": name, "size": size }))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Value::Array(items))
            }
        });
    }

    // 6. dockerVolume.getVolumeConfig
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerVolume.getVolumeConfig", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: VolumeNameInput = parse_input(input)?;
                validate_volume_name(&parsed.volume_name)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let (stdout, _) = match target.as_ref() {
                    Some(ssh_target) => {
                        let quoted = quote_arg(&parsed.volume_name, "volume name")?;
                        let cmd = format!("docker volume inspect {quoted}");
                        run_remote_cmd(&svc, ssh_target, &cmd).await?
                    }
                    None => {
                        run_local_docker(&["volume", "inspect", &parsed.volume_name], None).await?
                    }
                };

                let parsed_json: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                    internal_err(format!("Failed to parse volume config: {err}"))
                })?;
                Ok(parsed_json
                    .as_array()
                    .and_then(|a| a.first())
                    .cloned()
                    .unwrap_or(Value::Null))
            }
        });
    }

    // 7. dockerVolume.removeVolume
    {
        let svc = Arc::clone(&services);
        router.register_mutation("dockerVolume.removeVolume", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: VolumeNameInput = parse_input(input)?;
                validate_volume_name(&parsed.volume_name)?;
                let (session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                match target.as_ref() {
                    Some(ssh_target) => {
                        let quoted = quote_arg(&parsed.volume_name, "volume name")?;
                        let cmd = format!("docker volume rm {quoted}");
                        run_remote_cmd(&svc, ssh_target, &cmd).await?;
                    }
                    None => {
                        run_local_docker(&["volume", "rm", &parsed.volume_name], None).await?;
                    }
                }
                Ok(Value::Null)
            }
        });
    }

    // 8. dockerVolume.listVolumeFiles
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerVolume.listVolumeFiles", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: VolumePathInput = parse_input(input)?;
                validate_volume_name(&parsed.volume_name)?;
                validate_volume_path(&parsed.path, true)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let mount_spec = format!("{}:{VOLUME_MOUNT}:ro", parsed.volume_name);
                let full_path = format!("{VOLUME_MOUNT}{}", parsed.path);
                let (stdout, _) = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_mount = quote_arg(&mount_spec, "volume mount")?;
                        let q_path = quote_arg(&full_path, "volume path")?;
                        let cmd = format!("docker run --rm -v {q_mount} busybox ls -1Ap {q_path}");
                        run_remote_cmd(&svc, ssh_target, &cmd).await?
                    }
                    None => {
                        run_local_docker(
                            &["run", "--rm", "-v", &mount_spec, "busybox", "ls", "-1Ap", &full_path],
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
                    .map(|(is_dir, name)| {
                        json!({
                            "name": name,
                            "isDirectory": is_dir,
                        })
                    })
                    .collect();
                Ok(Value::Array(result))
            }
        });
    }

    // 9. dockerVolume.readVolumeFile
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerVolume.readVolumeFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: VolumePathInput = parse_input(input)?;
                validate_volume_name(&parsed.volume_name)?;
                validate_volume_path(&parsed.path, true)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let mount_spec = format!("{}:{VOLUME_MOUNT}:ro", parsed.volume_name);
                let full_path = format!("{VOLUME_MOUNT}{}", parsed.path);
                let raw_bytes: Vec<u8> = match target.as_ref() {
                    Some(ssh_target) => {
                        let q_mount = quote_arg(&mount_spec, "volume mount")?;
                        let q_path = quote_arg(&full_path, "volume path")?;
                        let limit = CONTAINER_FILE_SIZE_LIMIT + 1;
                        let cmd = format!(
                            "docker run --rm -v {q_mount} busybox cat {q_path} | head -c {limit} | base64 | tr -d '\\n'"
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
                        let (bytes, _) = run_local_docker_bytes(
                            &["run", "--rm", "-v", &mount_spec, "busybox", "cat", &full_path],
                            None,
                        )
                        .await?;
                        if bytes.len() > CONTAINER_FILE_SIZE_LIMIT + 1 {
                            bytes[..CONTAINER_FILE_SIZE_LIMIT + 1].to_vec()
                        } else {
                            bytes
                        }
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

    // 10. dockerVolume.writeVolumeFile
    {
        let svc = Arc::clone(&services);
        router.register_mutation("dockerVolume.writeVolumeFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: WriteVolumeFileInput = parse_input(input)?;
                validate_volume_name(&parsed.volume_name)?;
                validate_volume_path(&parsed.path, true)?;
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                if parsed.content.len() > CONTAINER_FILE_SIZE_LIMIT {
                    return Err(TrpcError::bad_request(
                        "File is too large to save from the editor (max 512KB)",
                    ));
                }

                let b64_content = BASE64.encode(parsed.content.as_bytes());
                let mount_spec = format!("{}:{VOLUME_MOUNT}", parsed.volume_name);
                let full_path = format!("{VOLUME_MOUNT}{}", parsed.path);
                match target.as_ref() {
                    Some(ssh_target) => {
                        let q_mount = quote_arg(&mount_spec, "volume mount")?;
                        let q_path = quote_arg(&full_path, "volume path")?;
                        let inner = format!("base64 -d > {q_path}");
                        let q_inner = quote_arg(&inner, "command")?;
                        let cmd = format!("docker run --rm -i -v {q_mount} busybox sh -c {q_inner}");
                        run_remote_cmd_with_stdin(&svc, ssh_target, &cmd, b64_content.as_bytes())
                            .await?;
                    }
                    None => {
                        let q_path = quote_arg(&full_path, "volume path")?;
                        let inner = format!("cat > {q_path}");
                        run_local_docker(
                            &["run", "--rm", "-i", "-v", &mount_spec, "busybox", "sh", "-c", &inner],
                            Some(parsed.content.as_bytes()),
                        )
                        .await?;
                    }
                }
                Ok(Value::Null)
            }
        });
    }

    // 11. dockerVolume.deleteVolumeFile
    {
        let svc = Arc::clone(&services);
        router.register_mutation("dockerVolume.deleteVolumeFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: VolumePathInput = parse_input(input)?;
                validate_volume_name(&parsed.volume_name)?;
                validate_volume_path(&parsed.path, false)?;
                let (session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let mount_spec = format!("{}:{VOLUME_MOUNT}", parsed.volume_name);
                let full_path = format!("{VOLUME_MOUNT}{}", parsed.path);
                match target.as_ref() {
                    Some(ssh_target) => {
                        let q_mount = quote_arg(&mount_spec, "volume mount")?;
                        let q_path = quote_arg(&full_path, "volume path")?;
                        let cmd = format!("docker run --rm -v {q_mount} busybox rm -rf {q_path}");
                        run_remote_cmd(&svc, ssh_target, &cmd).await?;
                    }
                    None => {
                        run_local_docker(
                            &["run", "--rm", "-v", &mount_spec, "busybox", "rm", "-rf", &full_path],
                            None,
                        )
                        .await?;
                    }
                }
                Ok(Value::Null)
            }
        });
    }

    // ── dockerDiskUsage (3) ─────────────────────────────────────────────────

    // 12. dockerDiskUsage.getDiskUsage
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerDiskUsage.getDiskUsage", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let (stdout, _) = match target.as_ref() {
                    Some(ssh_target) => {
                        run_remote_cmd(&svc, ssh_target, "docker system df --format '{{json .}}'")
                            .await?
                    }
                    None => {
                        run_local_docker(&["system", "df", "--format", "{{json .}}"], None).await?
                    }
                };

                let items: Vec<Value> = stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter_map(|line| {
                        let data: Value = serde_json::from_str(line).ok()?;
                        let size_str = data.get("Size").and_then(Value::as_str).unwrap_or("");
                        let total_count = data
                            .get("TotalCount")
                            .and_then(|v| {
                                v.as_str()
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .or_else(|| v.as_i64())
                            })
                            .unwrap_or(0);
                        let active = data
                            .get("Active")
                            .and_then(|v| {
                                v.as_str()
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .or_else(|| v.as_i64())
                            })
                            .unwrap_or(0);
                        Some(json!({
                            "type": data.get("Type").and_then(Value::as_str).unwrap_or(""),
                            "totalCount": total_count,
                            "active": active,
                            "size": size_str,
                            "reclaimable": data.get("Reclaimable").and_then(Value::as_str).unwrap_or(""),
                            "sizeBytes": parse_size_to_bytes(size_str),
                        }))
                    })
                    .collect();
                Ok(Value::Array(items))
            }
        });
    }

    // 13. dockerDiskUsage.getBuildCache
    {
        let svc = Arc::clone(&services);
        router.register_query("dockerDiskUsage.getBuildCache", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let res = match target.as_ref() {
                    Some(ssh_target) => {
                        run_remote_cmd(
                            &svc,
                            ssh_target,
                            "docker system df -v --format '{{json .}}'",
                        )
                        .await
                    }
                    None => {
                        run_local_docker(&["system", "df", "-v", "--format", "{{json .}}"], None)
                            .await
                    }
                };

                let Ok((stdout, _)) = res else {
                    return Ok(json!([]));
                };
                let Ok(disk_usage) = serde_json::from_str::<Value>(stdout.trim()) else {
                    return Ok(json!([]));
                };

                let items: Vec<Value> = disk_usage
                    .get("BuildCache")
                    .and_then(Value::as_array)
                    .map(|entries| {
                        entries
                            .iter()
                            .map(|entry| {
                                let size_str =
                                    entry.get("Size").and_then(Value::as_str).unwrap_or("");
                                let usage_count = entry
                                    .get("UsageCount")
                                    .and_then(|v| {
                                        v.as_str()
                                            .and_then(|s| s.parse::<i64>().ok())
                                            .or_else(|| v.as_i64())
                                    })
                                    .unwrap_or(0);
                                let shared = entry
                                    .get("Shared")
                                    .and_then(|v| {
                                        v.as_bool()
                                            .or_else(|| v.as_str().map(|s| s == "true"))
                                    })
                                    .unwrap_or(false);
                                let in_use = entry
                                    .get("InUse")
                                    .and_then(|v| {
                                        v.as_bool()
                                            .or_else(|| v.as_str().map(|s| s == "true"))
                                    })
                                    .unwrap_or(false);
                                json!({
                                    "id": entry.get("ID").and_then(Value::as_str).unwrap_or(""),
                                    "type": entry.get("CacheType").and_then(Value::as_str).unwrap_or(""),
                                    "description": entry.get("Description").and_then(Value::as_str).unwrap_or(""),
                                    "size": size_str,
                                    "sizeBytes": parse_size_to_bytes(size_str),
                                    "createdSince": entry.get("CreatedSince").and_then(Value::as_str).unwrap_or(""),
                                    "lastUsedSince": entry.get("LastUsedSince").and_then(Value::as_str).unwrap_or(""),
                                    "usageCount": usage_count,
                                    "shared": shared,
                                    "inUse": in_use,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Value::Array(items))
            }
        });
    }

    // 14. dockerDiskUsage.pruneBuildCache
    {
        let svc = Arc::clone(&services);
        router.register_mutation("dockerDiskUsage.pruneBuildCache", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input).unwrap_or_default();
                let (_session, _perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                match target.as_ref() {
                    Some(ssh_target) => {
                        run_remote_cmd(
                            &svc,
                            ssh_target,
                            "docker builder prune --all --force",
                        )
                        .await?;
                    }
                    None => {
                        run_local_docker(&["builder", "prune", "--all", "--force"], None).await?;
                    }
                }
                Ok(Value::Null)
            }
        });
    }
}
