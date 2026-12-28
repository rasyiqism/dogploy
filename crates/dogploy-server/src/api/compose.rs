//! Port of upstream `compose` tRPC router (31/31 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx`, verifies owning
//!   project/environment/service/server membership and `MemberPermissions` BEFORE
//!   any DB mutation, secret read, queue enqueue, filesystem op, or SSH command.
//! - Foreign keys (`serverId`, `customGitSSHKeyId`, `githubId`, `gitlabId`,
//!   `bitbucketId`, `giteaId`, `azureDevopsId`) are verified to belong to the
//!   caller's organization before insert or update.
//! - `env` is encrypted with `FieldCipher::encrypt` (`enc:v1:`) on write and
//!   decrypted on read; decrypt failures fail closed with a redacted
//!   `INTERNAL_SERVER_ERROR` (never leaking raw `enc:v1:` ciphertext).
//! - `deploy` and `redeploy` insert a `"deployment"` row and enqueue
//!   non-blocking onto `services.queue`.
//! - `search` escapes SQL LIKE wildcards (`\`, `%`, `_`) with `ESCAPE '\'`.
//! - `validate_since` uses `strip_suffix` (never byte-index slicing).
//! - Dynamic shell arguments are quoted with `dogploy_runtime::shell_quote`.
//! - No proprietary code and no DB transaction held across SSH/Docker I/O.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use dogploy_auth::{
    can_access_environment, can_access_project, can_access_server, MemberPermissions,
};
use dogploy_crypto::FieldCipher;
use dogploy_queue::{DeploymentJob, DeploymentTarget};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder, Row};
use tokio::process::Command;

use crate::api::context::{
    deserialize_double_option, generate_id, has_permission, is_api_key_request, map_db_err,
    parse_input, require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::redirects::{check_compose_access, ComposeAccessContext};
use crate::deployer::{resolve_log_file_path, validate_safe_segment};

const LOCAL_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_REMOTE_BASE: &str = "/etc/dokploy";

const COMPOSE_COLS: &str = r#"
    c."composeId", c."name", c."appName", c."description", c."env",
    c."composeFile", c."refreshToken",
    c."sourceType"::text AS "sourceType",
    c."composeType"::text AS "composeType",
    c."repository", c."owner", c."branch", c."autoDeploy",
    c."gitlabProjectId", c."gitlabRepository", c."gitlabOwner",
    c."gitlabBranch", c."gitlabPathNamespace",
    c."bitbucketRepository", c."bitbucketRepositorySlug",
    c."bitbucketOwner", c."bitbucketBranch",
    c."giteaRepository", c."giteaOwner", c."giteaBranch",
    c."azureDevopsProject", c."azureDevopsRepository", c."azureDevopsBranch",
    c."customGitUrl", c."customGitBranch", c."customGitSSHKeyId",
    c."command", c."createEnvFile", c."enableSubmodules", c."composePath",
    c."suffix", c."randomize", c."isolatedDeployment",
    c."isolatedDeploymentsVolume", c."pullImages",
    c."triggerType"::text AS "triggerType", c."triggerTags",
    c."composeStatus"::text AS "composeStatus",
    c."resourceLimitsOverride", c."overrideMemoryLimit", c."overrideCpuLimit",
    c."icon", c."environmentId", c."assignedTo", c."createdAt",
    c."watchPaths", c."githubId", c."gitlabId", c."bitbucketId",
    c."giteaId", c."azureDevopsId", c."serverId", c."serviceNetworks"
"#;

fn sq(s: &str) -> Result<String, TrpcError> {
    shell_quote(s).map_err(|_| TrpcError::bad_request("Invalid shell argument"))
}

fn encrypt_opt(cipher: &FieldCipher, value: Option<String>) -> Result<Option<String>, TrpcError> {
    match value {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(Some(String::new())),
        Some(s) => cipher.encrypt(&s).map(Some).map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to encrypt compose secret",
            )
        }),
    }
}

/// Fails closed with a redacted error on decrypt failure (never leaks `enc:v1:`).
fn decrypt_opt_fail_closed(
    cipher: &FieldCipher,
    value: Option<String>,
) -> Result<Option<String>, TrpcError> {
    match value {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(Some(String::new())),
        Some(s) => cipher.decrypt(&s).map(Some).map_err(|_| {
            tracing::error!("failed to decrypt compose secret field");
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to decrypt compose secret",
            )
        }),
    }
}

fn redact_opt(value: Option<String>) -> Option<String> {
    value.map(|_| "[REDACTED]".to_owned())
}

fn sanitize_app_name(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
        if slug.len() >= 32 {
            break;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug = "compose".to_owned();
    }
    let suffix = random_suffix(6);
    format!("{slug}-{suffix}")
}

fn random_suffix(len: usize) -> String {
    generate_id()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(len)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn escape_like(term: &str) -> String {
    let mut out = String::with_capacity(term.len());
    for ch in term.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn validate_source_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "git" => Ok("git"),
        "github" => Ok("github"),
        "gitlab" => Ok("gitlab"),
        "bitbucket" => Ok("bitbucket"),
        "gitea" => Ok("gitea"),
        "azure-devops" => Ok("azure-devops"),
        "raw" => Ok("raw"),
        _ => Err(TrpcError::bad_request(format!("Invalid sourceType: {raw}"))),
    }
}

fn validate_compose_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "docker-compose" => Ok("docker-compose"),
        "stack" => Ok("stack"),
        _ => Err(TrpcError::bad_request(format!("Invalid composeType: {raw}"))),
    }
}

fn validate_trigger_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "push" => Ok("push"),
        "tag" => Ok("tag"),
        _ => Err(TrpcError::bad_request(format!("Invalid triggerType: {raw}"))),
    }
}

fn validate_compose_status(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "idle" => Ok("idle"),
        "running" => Ok("running"),
        "done" => Ok("done"),
        "error" => Ok("error"),
        _ => Err(TrpcError::bad_request(format!("Invalid composeStatus: {raw}"))),
    }
}

fn validate_safe_compose_path(raw: &str) -> Result<(), TrpcError> {
    let lower = raw.to_ascii_lowercase();
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || std::path::Path::new(raw).is_absolute()
        || raw.split('/').any(|seg| seg == "..")
        || lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return Err(TrpcError::bad_request("Invalid composePath"));
    }
    Ok(())
}

fn validate_safe_suffix(raw: &str) -> Result<(), TrpcError> {
    if raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(TrpcError::bad_request("Invalid suffix"));
    }
    Ok(())
}

fn validate_container_id(raw: &str) -> Result<(), TrpcError> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.len() > 128
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(TrpcError::bad_request("Invalid container id."));
    }
    Ok(())
}

/// Validates `since` parameter using `strip_suffix` (never byte-index slicing).
fn validate_since(raw: &str) -> Result<(), TrpcError> {
    if raw == "all" {
        return Ok(());
    }
    if let Some(num) = raw.strip_suffix(['s', 'm', 'h', 'd']) {
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(());
        }
    }
    Err(TrpcError::bad_request("Invalid since format"))
}

fn validate_log_search(raw: &str) -> Result<(), TrpcError> {
    if raw.len() > 500
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'))
    {
        return Err(TrpcError::bad_request("Invalid search pattern"));
    }
    Ok(())
}

/// Extracts top-level service names under `services:` from a Docker Compose YAML document.
fn parse_compose_services(yaml: &str) -> Vec<String> {
    let mut services = Vec::new();
    let mut in_services = false;
    let mut service_indent: Option<usize> = None;

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();

        if !in_services {
            if indent == 0 && (trimmed == "services:" || trimmed.starts_with("services:")) {
                in_services = true;
                service_indent = None;
            }
            continue;
        }

        if indent == 0 {
            break;
        }

        if let Some(expected) = service_indent {
            if indent < expected {
                break;
            }
            if indent != expected {
                continue;
            }
        } else {
            service_indent = Some(indent);
        }

        if let Some((key, _)) = trimmed.split_once(':') {
            let clean = key.trim().trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() && !services.iter().any(|s| s == clean) {
                services.push(clean.to_owned());
            }
        }
    }

    services
}

async fn check_env_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    environment_id: &str,
) -> Result<(String, String), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT e."environmentId", p."projectId", p."organizationId"
        FROM "environment" e
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE e."environmentId" = $1
        LIMIT 1
        "#,
    )
    .bind(environment_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Environment not found",
        ));
    };

    let env_org_id: String = row.get("organizationId");
    if env_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this environment",
        ));
    }

    let project_id: String = row.get("projectId");
    if perms.role == "member"
        && (!can_access_project(perms, &project_id)
            || !can_access_environment(perms, environment_id))
    {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this environment",
        ));
    }

    Ok((project_id, environment_id.to_owned()))
}

async fn check_server_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<(), TrpcError> {
    let srv_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(srv_org_id) = srv_org else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };
    if srv_org_id != org_id || !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this server",
        ));
    }
    Ok(())
}

async fn verify_ssh_key_org(
    services: &AppServices,
    org_id: &str,
    ssh_key_id: &str,
) -> Result<(), TrpcError> {
    let key_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "ssh-key" WHERE "sshKeyId" = $1 LIMIT 1"#,
    )
    .bind(ssh_key_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(key_org_id) = key_org else {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this SSH key",
        ));
    };
    if key_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this SSH key",
        ));
    }
    Ok(())
}

async fn verify_git_provider_fk_org(
    services: &AppServices,
    org_id: &str,
    table: &str,
    pk_col: &str,
    id: &str,
) -> Result<(), TrpcError> {
    let sql = format!(
        r#"
        SELECT gp."organizationId"
        FROM "{table}" p
        INNER JOIN "git_provider" gp ON gp."gitProviderId" = p."gitProviderId"
        WHERE p."{pk_col}" = $1
        LIMIT 1
        "#
    );
    let prov_org: Option<String> = sqlx::query_scalar(&sql)
        .bind(id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?;

    let Some(prov_org_id) = prov_org else {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this git provider",
        ));
    };
    if prov_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this git provider",
        ));
    }
    Ok(())
}

async fn append_member_service(
    services: &AppServices,
    org_id: &str,
    user_id: &str,
    role: &str,
    service_id: &str,
) -> Result<(), TrpcError> {
    if role != "member" {
        return Ok(());
    }
    sqlx::query(
        r#"
        UPDATE "member"
        SET "accesedServices" = array_append(COALESCE("accesedServices", ARRAY[]::text[]), $1)
        WHERE "organization_id" = $2 AND "user_id" = $3
          AND NOT ($1 = ANY(COALESCE("accesedServices", ARRAY[]::text[])))
        "#,
    )
    .bind(service_id)
    .bind(org_id)
    .bind(user_id)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn fetch_compose_row(services: &AppServices, compose_id: &str) -> Result<PgRow, TrpcError> {
    let sql = format!(
        r#"SELECT {COMPOSE_COLS} FROM "compose" c WHERE c."composeId" = $1 LIMIT 1"#
    );
    sqlx::query(&sql)
        .bind(compose_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Compose service not found"))
}

fn row_to_compose_json(
    row: &PgRow,
    cipher: Option<&FieldCipher>,
    can_read_refresh_token: bool,
) -> Result<Value, TrpcError> {
    let raw_env: Option<String> = row.get("env");
    let env = match cipher {
        Some(c) => decrypt_opt_fail_closed(c, raw_env)?,
        None => redact_opt(raw_env),
    };
    let refresh_token = if can_read_refresh_token {
        row.get::<Option<String>, _>("refreshToken")
    } else {
        None
    };

    let mut m = serde_json::Map::new();
    macro_rules! ins {
        ($k:literal, $t:ty) => {
            m.insert($k.to_owned(), json!(row.get::<$t, _>($k)));
        };
    }
    ins!("composeId", String);
    ins!("name", String);
    ins!("appName", String);
    ins!("description", Option<String>);
    m.insert("env".to_owned(), json!(env));
    ins!("composeFile", String);
    m.insert("refreshToken".to_owned(), json!(refresh_token));
    ins!("sourceType", String);
    ins!("composeType", String);
    ins!("repository", Option<String>);
    ins!("owner", Option<String>);
    ins!("branch", Option<String>);
    ins!("autoDeploy", Option<bool>);
    ins!("gitlabProjectId", Option<i32>);
    ins!("gitlabRepository", Option<String>);
    ins!("gitlabOwner", Option<String>);
    ins!("gitlabBranch", Option<String>);
    ins!("gitlabPathNamespace", Option<String>);
    ins!("bitbucketRepository", Option<String>);
    ins!("bitbucketRepositorySlug", Option<String>);
    ins!("bitbucketOwner", Option<String>);
    ins!("bitbucketBranch", Option<String>);
    ins!("giteaRepository", Option<String>);
    ins!("giteaOwner", Option<String>);
    ins!("giteaBranch", Option<String>);
    ins!("azureDevopsProject", Option<String>);
    ins!("azureDevopsRepository", Option<String>);
    ins!("azureDevopsBranch", Option<String>);
    ins!("customGitUrl", Option<String>);
    ins!("customGitBranch", Option<String>);
    ins!("customGitSSHKeyId", Option<String>);
    ins!("command", String);
    ins!("createEnvFile", bool);
    ins!("enableSubmodules", bool);
    ins!("composePath", String);
    ins!("suffix", String);
    ins!("randomize", bool);
    ins!("isolatedDeployment", bool);
    ins!("isolatedDeploymentsVolume", bool);
    ins!("pullImages", bool);
    ins!("triggerType", Option<String>);
    ins!("triggerTags", Option<Vec<String>>);
    ins!("composeStatus", String);
    ins!("resourceLimitsOverride", bool);
    ins!("overrideMemoryLimit", Option<String>);
    ins!("overrideCpuLimit", Option<String>);
    ins!("icon", Option<String>);
    ins!("environmentId", String);
    ins!("assignedTo", Option<String>);
    ins!("createdAt", String);
    ins!("watchPaths", Option<Vec<String>>);
    ins!("githubId", Option<String>);
    ins!("gitlabId", Option<String>);
    ins!("bitbucketId", Option<String>);
    ins!("giteaId", Option<String>);
    ins!("azureDevopsId", Option<String>);
    ins!("serverId", Option<String>);
    ins!("serviceNetworks", Option<Value>);
    Ok(Value::Object(m))
}

async fn load_ssh_target(services: &AppServices, server_id: &str) -> Result<SshTarget, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."ipAddress", s."port", s."username", k."privateKey"
        FROM "server" s
        INNER JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::bad_request("Server or SSH key not configured"))?;

    let enc_key: String = row.get("privateKey");
    let private_key_pem = services.cipher.decrypt(&enc_key).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to decrypt SSH key",
        )
    })?;

    let port: i32 = row.get("port");
    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port: u16::try_from(port).unwrap_or(22),
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

async fn run_local_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let output = tokio::time::timeout(
        LOCAL_CMD_TIMEOUT,
        Command::new(program)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "command timed out".to_owned())?
    .map_err(|e| format!("failed to execute {program}: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

async fn enqueue_compose_deployment(
    services: &AppServices,
    cmp: &ComposeAccessContext,
    title: &str,
    description: &str,
    job_type: &str,
    fresh_volumes: bool,
) -> Result<String, TrpcError> {
    validate_safe_segment(&cmp.app_name, "appName").map_err(TrpcError::bad_request)?;
    let deployment_id = generate_id();
    let log_path = resolve_log_file_path(&services.paths, &cmp.app_name, &deployment_id)
        .map_err(TrpcError::bad_request)?;
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "description", "status", "logPath",
            "composeId", "serverId", "createdAt"
        )
        VALUES ($1, $2, $3, 'running'::"deploymentStatus", $4, $5, $6, $7)
        "#,
    )
    .bind(&deployment_id)
    .bind(title)
    .bind(description)
    .bind(log_path.to_string_lossy().as_ref())
    .bind(&cmp.compose_id)
    .bind(&cmp.server_id)
    .bind(&now_str)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    let job = DeploymentJob {
        server_id: cmp.server_id.clone(),
        target: DeploymentTarget::Compose {
            compose_id: cmp.compose_id.clone(),
        },
        payload: json!({
            "deploymentId": deployment_id,
            "composeId": cmp.compose_id,
            "title": title,
            "description": description,
            "type": job_type,
            "applicationType": "compose",
            "server": cmp.server_id.is_some(),
            "serverId": cmp.server_id,
            "freshVolumes": fresh_volumes,
        }),
    };

    services
        .queue
        .add("deployments".to_owned(), job)
        .await
        .map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Deployment queue is unavailable",
            )
        })?;

    Ok(deployment_id)
}

fn decode_template_base64(base64_str: &str) -> Result<(String, String), TrpcError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(base64_str.trim())
        .map_err(|_| TrpcError::bad_request("Invalid base64 template payload"))?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|_| TrpcError::bad_request("Template payload must be valid JSON"))?;
    let compose = val
        .get("compose")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            TrpcError::bad_request(
                "Invalid template format. Must contain compose and config fields",
            )
        })?
        .to_owned();
    let config = val
        .get("config")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            TrpcError::bad_request(
                "Invalid template format. Must contain compose and config fields",
            )
        })?
        .to_owned();
    Ok((compose, config))
}

fn extract_envs_from_toml_config(config_toml: &str, app_name: &str, server_ip: &str) -> Vec<String> {
    let mut envs = Vec::new();
    let mut in_env = false;
    for raw_line in config_toml.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_env = line == "[config.env]" || line == "[env]" || line == "[variables]";
            continue;
        }
        if in_env {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .replace("${APP_NAME}", app_name)
                    .replace("${SERVER_IP}", server_ip);
                if !key.is_empty() {
                    envs.push(format!("{key}={val}"));
                }
            }
        }
    }
    envs
}

fn default_compose_command(app_name: &str, compose_path: &str, custom_cmd: &str) -> String {
    if !custom_cmd.trim().is_empty() {
        return format!("docker {}", custom_cmd.trim());
    }
    format!(
        "docker compose -p {app_name} -f {compose_path} up -d --build --remove-orphans"
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposeIdInput {
    compose_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateComposeInput {
    name: String,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    environment_id: String,
    #[serde(default)]
    compose_type: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
    #[serde(default)]
    compose_file: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    compose_path: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    github_id: Option<String>,
    #[serde(default)]
    gitlab_id: Option<String>,
    #[serde(default)]
    bitbucket_id: Option<String>,
    #[serde(default)]
    gitea_id: Option<String>,
    #[serde(default)]
    azure_devops_id: Option<String>,
    #[serde(rename = "customGitSSHKeyId", default)]
    custom_git_ssh_key_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateComposeInput {
    compose_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    env: Option<Option<String>>,
    #[serde(default)]
    compose_file: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
    #[serde(default)]
    compose_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    repository: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    owner: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    branch: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    auto_deploy: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_project_id: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_repository: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_owner: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_branch: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_path_namespace: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    bitbucket_repository: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    bitbucket_repository_slug: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    bitbucket_owner: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    bitbucket_branch: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitea_repository: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitea_owner: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitea_branch: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    azure_devops_project: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    azure_devops_repository: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    azure_devops_branch: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    custom_git_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    custom_git_branch: Option<Option<String>>,
    #[serde(
        rename = "customGitSSHKeyId",
        default,
        deserialize_with = "deserialize_double_option"
    )]
    custom_git_ssh_key_id: Option<Option<String>>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    create_env_file: Option<bool>,
    #[serde(default)]
    enable_submodules: Option<bool>,
    #[serde(default)]
    compose_path: Option<String>,
    #[serde(default)]
    suffix: Option<String>,
    #[serde(default)]
    randomize: Option<bool>,
    #[serde(default)]
    isolated_deployment: Option<bool>,
    #[serde(default)]
    isolated_deployments_volume: Option<bool>,
    #[serde(default)]
    pull_images: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    trigger_type: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    trigger_tags: Option<Option<Vec<String>>>,
    #[serde(default)]
    compose_status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    watch_paths: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    github_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    bitbucket_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitea_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    azure_devops_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    server_id: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveEnvInput {
    compose_id: String,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    create_env_file: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteComposeInput {
    compose_id: String,
    #[serde(default)]
    delete_volumes: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoadServicesInput {
    compose_id: String,
    #[serde(default = "default_cache")]
    r#type: String,
}

fn default_cache() -> String {
    "cache".to_owned()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoadMountsInput {
    compose_id: String,
    service_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RandomizeInput {
    compose_id: String,
    #[serde(default)]
    suffix: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeployInput {
    compose_id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    fresh_volumes: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeployTemplateInput {
    environment_id: String,
    #[serde(default)]
    server_id: Option<String>,
    id: String,
    #[serde(default)]
    base_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplatesQueryInput {
    #[serde(default)]
    base_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveComposeInput {
    compose_id: String,
    target_environment_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessTemplateInput {
    compose_id: String,
    base64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewTemplateInput {
    app_name: String,
    base64: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchComposeInput {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    environment_id: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

fn default_limit() -> i64 {
    20
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadLogsInput {
    compose_id: String,
    container_id: String,
    #[serde(default = "default_tail")]
    tail: u32,
    #[serde(default = "default_all")]
    since: String,
    #[serde(default)]
    search: Option<String>,
}

fn default_tail() -> u32 {
    100
}

fn default_all() -> String {
    "all".to_owned()
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. compose.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "service", "create")?;
                let parsed: CreateComposeInput = parse_input(input)?;
                if parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("name must not be empty"));
                }

                check_env_access(&svc, &org_id, &perms, &parsed.environment_id).await?;
                if let Some(ref sid) = parsed.server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?;
                }
                if let Some(ref kid) = parsed.custom_git_ssh_key_id {
                    verify_ssh_key_org(&svc, &org_id, kid).await?;
                }
                if let Some(ref gid) = parsed.github_id {
                    verify_git_provider_fk_org(&svc, &org_id, "github", "githubId", gid).await?;
                }
                if let Some(ref gid) = parsed.gitlab_id {
                    verify_git_provider_fk_org(&svc, &org_id, "gitlab", "gitlabId", gid).await?;
                }
                if let Some(ref gid) = parsed.bitbucket_id {
                    verify_git_provider_fk_org(&svc, &org_id, "bitbucket", "bitbucketId", gid)
                        .await?;
                }
                if let Some(ref gid) = parsed.gitea_id {
                    verify_git_provider_fk_org(&svc, &org_id, "gitea", "giteaId", gid).await?;
                }
                if let Some(ref gid) = parsed.azure_devops_id {
                    verify_git_provider_fk_org(
                        &svc,
                        &org_id,
                        "azure_devops",
                        "azureDevopsId",
                        gid,
                    )
                    .await?;
                }

                let source_type =
                    validate_source_type(parsed.source_type.as_deref().unwrap_or("github"))?;
                let compose_type = validate_compose_type(
                    parsed.compose_type.as_deref().unwrap_or("docker-compose"),
                )?;
                let compose_path = parsed
                    .compose_path
                    .as_deref()
                    .unwrap_or("./docker-compose.yml");
                validate_safe_compose_path(compose_path)?;

                let app_name = match parsed.app_name.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => {
                        validate_safe_segment(raw.trim(), "appName")
                            .map_err(TrpcError::bad_request)?;
                        raw.trim().to_owned()
                    }
                    _ => sanitize_app_name(&parsed.name),
                };

                let compose_id = generate_id();
                let refresh_token = generate_id();
                let created_at = Utc::now().to_rfc3339();
                let enc_env = encrypt_opt(&svc.cipher, parsed.env)?;
                let compose_file = parsed.compose_file.unwrap_or_default();
                let command = parsed.command.unwrap_or_default();

                sqlx::query(
                    r#"
                    INSERT INTO "compose" (
                        "composeId", "name", "appName", "description", "env",
                        "composeFile", "refreshToken", "sourceType", "composeType",
                        "repository", "owner", "branch",
                        "githubId", "gitlabId", "bitbucketId", "giteaId", "azureDevopsId",
                        "customGitSSHKeyId", "command", "composePath",
                        "environmentId", "serverId", "createdAt"
                    )
                    VALUES (
                        $1, $2, $3, $4, $5,
                        $6, $7, $8::"sourceTypeCompose", $9::"composeType",
                        $10, $11, $12,
                        $13, $14, $15, $16, $17,
                        $18, $19, $20,
                        $21, $22, $23
                    )
                    "#,
                )
                .bind(&compose_id)
                .bind(parsed.name.trim())
                .bind(&app_name)
                .bind(&parsed.description)
                .bind(&enc_env)
                .bind(&compose_file)
                .bind(&refresh_token)
                .bind(source_type)
                .bind(compose_type)
                .bind(&parsed.repository)
                .bind(&parsed.owner)
                .bind(&parsed.branch)
                .bind(&parsed.github_id)
                .bind(&parsed.gitlab_id)
                .bind(&parsed.bitbucket_id)
                .bind(&parsed.gitea_id)
                .bind(&parsed.azure_devops_id)
                .bind(&parsed.custom_git_ssh_key_id)
                .bind(&command)
                .bind(compose_path)
                .bind(&parsed.environment_id)
                .bind(&parsed.server_id)
                .bind(&created_at)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                append_member_service(&svc, &org_id, &session.user_id, &perms.role, &compose_id)
                    .await?;

                let row = fetch_compose_row(&svc, &compose_id).await?;
                let can_deploy = has_permission(&perms, "deployment", "create");
                let env_cipher = if has_permission(&perms, "envVars", "read") {
                    Some(&svc.cipher)
                } else {
                    None
                };
                row_to_compose_json(&row, env_cipher, can_deploy)
            }
        });
    }

    // 2. compose.one
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(&svc, &org_id, &perms, &parsed.compose_id, "service", "read")
                    .await?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let can_deploy = has_permission(&perms, "deployment", "create");
                let env_cipher = if has_permission(&perms, "envVars", "read") {
                    Some(&svc.cipher)
                } else {
                    None
                };
                let mut val = row_to_compose_json(&row, env_cipher, can_deploy)?;
                if let Some(obj) = val.as_object_mut() {
                    enrich_compose_relations(&svc.pool, &row, obj).await?;
                    obj.insert("hasGitProviderAccess".to_owned(), Value::Bool(true));
                    obj.insert("unauthorizedProvider".to_owned(), Value::Null);
                }
                Ok(val)
            }
        });
    }

    // 3. compose.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateComposeInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                if let Some(Some(ref sid)) = parsed.server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?;
                }
                if let Some(Some(ref kid)) = parsed.custom_git_ssh_key_id {
                    verify_ssh_key_org(&svc, &org_id, kid).await?;
                }
                if let Some(Some(ref gid)) = parsed.github_id {
                    verify_git_provider_fk_org(&svc, &org_id, "github", "githubId", gid).await?;
                }
                if let Some(Some(ref gid)) = parsed.gitlab_id {
                    verify_git_provider_fk_org(&svc, &org_id, "gitlab", "gitlabId", gid).await?;
                }
                if let Some(Some(ref gid)) = parsed.bitbucket_id {
                    verify_git_provider_fk_org(&svc, &org_id, "bitbucket", "bitbucketId", gid)
                        .await?;
                }
                if let Some(Some(ref gid)) = parsed.gitea_id {
                    verify_git_provider_fk_org(&svc, &org_id, "gitea", "giteaId", gid).await?;
                }
                if let Some(Some(ref gid)) = parsed.azure_devops_id {
                    verify_git_provider_fk_org(
                        &svc,
                        &org_id,
                        "azure_devops",
                        "azureDevopsId",
                        gid,
                    )
                    .await?;
                }
                if let Some(ref st) = parsed.source_type {
                    validate_source_type(st)?;
                }
                if let Some(ref ct) = parsed.compose_type {
                    validate_compose_type(ct)?;
                }
                if let Some(Some(ref tt)) = parsed.trigger_type {
                    validate_trigger_type(tt)?;
                }
                if let Some(ref cs) = parsed.compose_status {
                    validate_compose_status(cs)?;
                }
                if let Some(ref cp) = parsed.compose_path {
                    validate_safe_compose_path(cp)?;
                }
                if let Some(ref sfx) = parsed.suffix {
                    validate_safe_suffix(sfx)?;
                }

                let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(r#"UPDATE "compose" SET "#);
                let mut sep = qb.separated(", ");
                let mut any = false;

                macro_rules! set_val {
                    ($col:literal, $val:expr) => {
                        if let Some(v) = $val {
                            sep.push(concat!("\"", $col, "\" = "));
                            sep.push_bind_unseparated(v);
                            any = true;
                        }
                    };
                }
                macro_rules! set_enum {
                    ($col:literal, $enum_ty:literal, $val:expr) => {
                        if let Some(v) = $val {
                            sep.push(concat!("\"", $col, "\" = "));
                            sep.push_bind_unseparated(v);
                            sep.push_unseparated(concat!("::\"", $enum_ty, "\""));
                            any = true;
                        }
                    };
                }

                set_val!("name", parsed.name.as_deref().map(str::trim));
                set_val!("description", &parsed.description);
                if let Some(env_opt) = parsed.env {
                    let enc = encrypt_opt(&svc.cipher, env_opt)?;
                    sep.push(r#""env" = "#);
                    sep.push_bind_unseparated(enc);
                    any = true;
                }
                set_val!("composeFile", &parsed.compose_file);
                set_enum!("sourceType", "sourceTypeCompose", &parsed.source_type);
                set_enum!("composeType", "composeType", &parsed.compose_type);
                set_val!("repository", &parsed.repository);
                set_val!("owner", &parsed.owner);
                set_val!("branch", &parsed.branch);
                set_val!("autoDeploy", parsed.auto_deploy);
                set_val!("gitlabProjectId", parsed.gitlab_project_id);
                set_val!("gitlabRepository", &parsed.gitlab_repository);
                set_val!("gitlabOwner", &parsed.gitlab_owner);
                set_val!("gitlabBranch", &parsed.gitlab_branch);
                set_val!("gitlabPathNamespace", &parsed.gitlab_path_namespace);
                set_val!("bitbucketRepository", &parsed.bitbucket_repository);
                set_val!("bitbucketRepositorySlug", &parsed.bitbucket_repository_slug);
                set_val!("bitbucketOwner", &parsed.bitbucket_owner);
                set_val!("bitbucketBranch", &parsed.bitbucket_branch);
                set_val!("giteaRepository", &parsed.gitea_repository);
                set_val!("giteaOwner", &parsed.gitea_owner);
                set_val!("giteaBranch", &parsed.gitea_branch);
                set_val!("azureDevopsProject", &parsed.azure_devops_project);
                set_val!("azureDevopsRepository", &parsed.azure_devops_repository);
                set_val!("azureDevopsBranch", &parsed.azure_devops_branch);
                set_val!("customGitUrl", &parsed.custom_git_url);
                set_val!("customGitBranch", &parsed.custom_git_branch);
                set_val!("customGitSSHKeyId", &parsed.custom_git_ssh_key_id);
                set_val!("command", &parsed.command);
                set_val!("createEnvFile", parsed.create_env_file);
                set_val!("enableSubmodules", parsed.enable_submodules);
                set_val!("composePath", &parsed.compose_path);
                set_val!("suffix", &parsed.suffix);
                set_val!("randomize", parsed.randomize);
                set_val!("isolatedDeployment", parsed.isolated_deployment);
                set_val!("isolatedDeploymentsVolume", parsed.isolated_deployments_volume);
                set_val!("pullImages", parsed.pull_images);
                if let Some(tt_opt) = &parsed.trigger_type {
                    sep.push(r#""triggerType" = "#);
                    sep.push_bind_unseparated(tt_opt.clone());
                    sep.push_unseparated(r#"::"triggerType""#);
                    any = true;
                }
                set_val!("triggerTags", &parsed.trigger_tags);
                set_enum!("composeStatus", "applicationStatus", &parsed.compose_status);
                set_val!("watchPaths", &parsed.watch_paths);
                set_val!("githubId", &parsed.github_id);
                set_val!("gitlabId", &parsed.gitlab_id);
                set_val!("bitbucketId", &parsed.bitbucket_id);
                set_val!("giteaId", &parsed.gitea_id);
                set_val!("azureDevopsId", &parsed.azure_devops_id);
                set_val!("serverId", &parsed.server_id);

                if any {
                    qb.push(r#" WHERE "composeId" = "#);
                    qb.push_bind(&parsed.compose_id);
                    qb.build().execute(&svc.pool).await.map_err(map_db_err)?;
                }

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let can_deploy = has_permission(&perms, "deployment", "create");
                let env_cipher = if has_permission(&perms, "envVars", "read") {
                    Some(&svc.cipher)
                } else {
                    None
                };
                row_to_compose_json(&row, env_cipher, can_deploy)
            }
        });
    }

    // 4. compose.saveEnvironment
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.saveEnvironment", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SaveEnvInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "envVars",
                    "write",
                )
                .await?;

                let enc_env = encrypt_opt(&svc.cipher, parsed.env)?;
                sqlx::query(
                    r#"
                    UPDATE "compose"
                    SET "env" = $1, "createEnvFile" = COALESCE($2, "createEnvFile")
                    WHERE "composeId" = $3
                    "#,
                )
                .bind(&enc_env)
                .bind(parsed.create_env_file)
                .bind(&parsed.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 5. compose.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DeleteComposeInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "delete",
                )
                .await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let row = fetch_compose_row(&svc, &cmp.compose_id).await?;
                let response = row_to_compose_json(&row, None, false)?;

                sqlx::query(r#"DELETE FROM "compose" WHERE "composeId" = $1"#)
                    .bind(&cmp.compose_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                let target_id = cmp.compose_id.clone();
                let _ = svc
                    .queue
                    .remove_waiting(|job| {
                        matches!(&job.target, DeploymentTarget::Compose { compose_id } if compose_id == &target_id)
                    })
                    .await;

                // Best-effort cleanup outside DB tx
                if validate_safe_segment(&cmp.app_name, "appName").is_ok() {
                    let down_flag = if parsed.delete_volumes {
                        "down -v --remove-orphans"
                    } else {
                        "down --remove-orphans"
                    };
                    if let Some(ref server_id) = cmp.server_id {
                        if let Ok(target) = load_ssh_target(&svc, server_id).await {
                            if let Ok(q_app) = sq(&cmp.app_name) {
                                let cmd = format!(
                                    "docker compose -p {q_app} {down_flag} >/dev/null 2>&1 || true; rm -rf {DEFAULT_REMOTE_BASE}/compose/{q_app} >/dev/null 2>&1 || true"
                                );
                                let _ = svc.ssh.exec(&target, &cmd).await;
                            }
                        }
                    } else {
                        let args = if parsed.delete_volumes {
                            vec!["compose", "-p", cmp.app_name.as_str(), "down", "-v", "--remove-orphans"]
                        } else {
                            vec!["compose", "-p", cmp.app_name.as_str(), "down", "--remove-orphans"]
                        };
                        let _ = run_local_cmd("docker", &args).await;
                        let dir = svc.paths.compose_path().join(&cmp.app_name);
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                    }
                }

                Ok(response)
            }
        });
    }

    // 6. compose.cleanQueues
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.cleanQueues", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "create",
                )
                .await?;

                let target_id = parsed.compose_id;
                let _ = svc
                    .queue
                    .remove_waiting(|job| {
                        matches!(&job.target, DeploymentTarget::Compose { compose_id } if compose_id == &target_id)
                    })
                    .await;

                Ok(json!({ "success": true, "message": "Queues cleaned successfully" }))
            }
        });
    }

    // 7. compose.clearDeployments
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.clearDeployments", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "create",
                )
                .await?;

                sqlx::query(r#"DELETE FROM "deployment" WHERE "composeId" = $1"#)
                    .bind(&cmp.compose_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                if validate_safe_segment(&cmp.app_name, "appName").is_ok() {
                    if let Some(ref server_id) = cmp.server_id {
                        if let Ok(target) = load_ssh_target(&svc, server_id).await {
                            if let Ok(q_app) = sq(&cmp.app_name) {
                                let cmd = format!(
                                    "rm -rf {DEFAULT_REMOTE_BASE}/logs/{q_app}/* >/dev/null 2>&1 || true"
                                );
                                let _ = svc.ssh.exec(&target, &cmd).await;
                            }
                        }
                    } else {
                        let logs_dir = svc.paths.logs_path().join(&cmp.app_name);
                        let _ = tokio::fs::remove_dir_all(&logs_dir).await;
                    }
                }

                Ok(Value::Bool(true))
            }
        });
    }

    // 8. compose.killBuild
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.killBuild", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "cancel",
                )
                .await?;

                if validate_safe_segment(&cmp.app_name, "appName").is_ok() {
                    let pattern = format!("docker compose.*{}", cmp.app_name);
                    if let Some(ref server_id) = cmp.server_id {
                        if let Ok(target) = load_ssh_target(&svc, server_id).await {
                            if let Ok(q_pat) = sq(&pattern) {
                                let cmd = format!("pkill -f {q_pat} >/dev/null 2>&1 || true");
                                let _ = svc.ssh.exec(&target, &cmd).await;
                            }
                        }
                    } else {
                        let _ = run_local_cmd("pkill", &["-f", &pattern]).await;
                    }
                }

                Ok(json!({}))
            }
        });
    }

    // 9. compose.loadServices
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.loadServices", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: LoadServicesInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "read",
                )
                .await?;

                let row = fetch_compose_row(&svc, &cmp.compose_id).await?;
                let mut yaml: String = row.get("composeFile");

                if parsed.r#type == "fetch"
                    && yaml.trim().is_empty()
                    && validate_safe_segment(&cmp.app_name, "appName").is_ok()
                {
                    let compose_path: String = row.get("composePath");
                    validate_safe_compose_path(&compose_path)?;
                    let rel_compose_path = compose_path.trim_start_matches("./");
                    validate_safe_compose_path(rel_compose_path)?;
                    if let Some(ref server_id) = cmp.server_id {
                        if let Ok(target) = load_ssh_target(&svc, server_id).await {
                            let full = format!(
                                "{DEFAULT_REMOTE_BASE}/compose/{}/code/{rel_compose_path}",
                                cmp.app_name
                            );
                            if let Ok(q_full) = sq(&full) {
                                let cmd = format!("cat {q_full} 2>/dev/null || true");
                                if let Ok(out) = svc.ssh.exec(&target, &cmd).await {
                                    yaml = out.stdout;
                                }
                            }
                        }
                    } else {
                        let full = svc
                            .paths
                            .compose_path()
                            .join(&cmp.app_name)
                            .join("code")
                            .join(rel_compose_path);
                        if let Ok(content) = tokio::fs::read_to_string(&full).await {
                            yaml = content;
                        }
                    }
                }

                Ok(json!(parse_compose_services(&yaml)))
            }
        });
    }

    // 10. compose.loadMountsByService
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.loadMountsByService", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: LoadMountsInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                if parsed.service_name.trim().is_empty() {
                    return Err(TrpcError::bad_request("serviceName must not be empty"));
                }

                let filter_proj = format!("label=com.docker.compose.project={}", cmp.app_name);
                let filter_svc = format!("label=com.docker.compose.service={}", parsed.service_name);
                let out = if let Some(ref server_id) = cmp.server_id {
                    let target = load_ssh_target(&svc, server_id).await?;
                    let q_fp = sq(&filter_proj)?;
                    let q_fs = sq(&filter_svc)?;
                    let cmd = format!(
                        "cid=$(docker ps -aq --filter {q_fp} --filter {q_fs} | head -n 1); [ -n \"$cid\" ] && docker inspect --format '{{{{json .Mounts}}}}' \"$cid\" || echo '[]'"
                    );
                    svc.ssh
                        .exec(&target, &cmd)
                        .await
                        .map(|o| o.stdout)
                        .unwrap_or_else(|_| "[]".to_owned())
                } else {
                    match run_local_cmd(
                        "docker",
                        &["ps", "-aq", "--filter", &filter_proj, "--filter", &filter_svc],
                    )
                    .await
                    {
                        Ok(ids) => match ids.lines().next().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(cid) => run_local_cmd(
                                "docker",
                                &["inspect", "--format", "{{json .Mounts}}", cid],
                            )
                            .await
                            .unwrap_or_else(|_| "[]".to_owned()),
                            None => "[]".to_owned(),
                        },
                        Err(_) => "[]".to_owned(),
                    }
                };

                let mounts: Vec<Value> = serde_json::from_str(out.trim()).unwrap_or_default();
                let volumes: Vec<Value> = mounts
                    .into_iter()
                    .filter(|m| {
                        m.get("Type").and_then(Value::as_str) == Some("volume")
                            && m.get("Source")
                                .and_then(Value::as_str)
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                    })
                    .collect();

                Ok(Value::Array(volumes))
            }
        });
    }

    // 11. compose.fetchSourceType
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.fetchSourceType", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let source_type: String = row.get("sourceType");
                Ok(Value::String(source_type))
            }
        });
    }

    // 12. compose.randomizeCompose
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.randomizeCompose", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: RandomizeInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let suffix = match parsed.suffix.as_deref() {
                    Some(s) if !s.is_empty() => {
                        validate_safe_suffix(s)?;
                        s.to_owned()
                    }
                    _ => random_suffix(6),
                };

                sqlx::query(
                    r#"UPDATE "compose" SET "suffix" = $1, "randomize" = true WHERE "composeId" = $2"#,
                )
                .bind(&suffix)
                .bind(&parsed.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let compose_file: String = row.get("composeFile");
                Ok(Value::String(compose_file))
            }
        });
    }

    // 13. compose.isolatedDeployment
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.isolatedDeployment", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: RandomizeInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let suffix = match parsed.suffix.as_deref() {
                    Some(s) if !s.is_empty() => {
                        validate_safe_suffix(s)?;
                        s.to_owned()
                    }
                    _ => random_suffix(6),
                };

                sqlx::query(
                    r#"
                    UPDATE "compose"
                    SET "suffix" = $1, "isolatedDeployment" = true
                    WHERE "composeId" = $2
                    "#,
                )
                .bind(&suffix)
                .bind(&parsed.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let compose_file: String = row.get("composeFile");
                Ok(Value::String(compose_file))
            }
        });
    }

    // 14. compose.getConvertedCompose
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.getConvertedCompose", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let compose_file: String = row.get("composeFile");
                Ok(Value::String(compose_file))
            }
        });
    }

    // 15. compose.deploy
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.deploy", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DeployInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "create",
                )
                .await?;

                let title = parsed.title.as_deref().unwrap_or("Manual deployment");
                let description = parsed.description.as_deref().unwrap_or("");
                let deployment_id = enqueue_compose_deployment(
                    &svc,
                    &cmp,
                    title,
                    description,
                    "deploy",
                    parsed.fresh_volumes,
                )
                .await?;

                Ok(json!({
                    "success": true,
                    "message": "Deployment queued",
                    "composeId": cmp.compose_id,
                    "deploymentId": deployment_id,
                }))
            }
        });
    }

    // 16. compose.redeploy
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.redeploy", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DeployInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "create",
                )
                .await?;

                let title = parsed.title.as_deref().unwrap_or("Rebuild deployment");
                let description = parsed.description.as_deref().unwrap_or("");
                let deployment_id = enqueue_compose_deployment(
                    &svc,
                    &cmp,
                    title,
                    description,
                    "redeploy",
                    parsed.fresh_volumes,
                )
                .await?;

                Ok(json!({
                    "success": true,
                    "message": "Redeployment queued",
                    "composeId": cmp.compose_id,
                    "deploymentId": deployment_id,
                }))
            }
        });
    }

    // 17. compose.stop
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.stop", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "create",
                )
                .await?;

                if validate_safe_segment(&cmp.app_name, "appName").is_ok() {
                    if let Some(ref server_id) = cmp.server_id {
                        if let Ok(target) = load_ssh_target(&svc, server_id).await {
                            if let Ok(q_app) = sq(&cmp.app_name) {
                                let cmd = format!("docker compose -p {q_app} stop >/dev/null 2>&1 || true");
                                let _ = svc.ssh.exec(&target, &cmd).await;
                            }
                        }
                    } else {
                        let _ = run_local_cmd("docker", &["compose", "-p", &cmp.app_name, "stop"]).await;
                    }
                }

                sqlx::query(
                    r#"UPDATE "compose" SET "composeStatus" = 'idle'::"applicationStatus" WHERE "composeId" = $1"#,
                )
                .bind(&cmp.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 18. compose.start
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.start", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "create",
                )
                .await?;

                if validate_safe_segment(&cmp.app_name, "appName").is_ok() {
                    if let Some(ref server_id) = cmp.server_id {
                        if let Ok(target) = load_ssh_target(&svc, server_id).await {
                            if let Ok(q_app) = sq(&cmp.app_name) {
                                let cmd = format!("docker compose -p {q_app} start >/dev/null 2>&1 || true");
                                let _ = svc.ssh.exec(&target, &cmd).await;
                            }
                        }
                    } else {
                        let _ = run_local_cmd("docker", &["compose", "-p", &cmp.app_name, "start"]).await;
                    }
                }

                sqlx::query(
                    r#"UPDATE "compose" SET "composeStatus" = 'done'::"applicationStatus" WHERE "composeId" = $1"#,
                )
                .bind(&cmp.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 19. compose.getDefaultCommand
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.getDefaultCommand", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let app_name: String = row.get("appName");
                let compose_path: String = row.get("composePath");
                let command: String = row.get("command");
                Ok(Value::String(default_compose_command(
                    &app_name,
                    &compose_path,
                    &command,
                )))
            }
        });
    }

    // 20. compose.refreshToken
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.refreshToken", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let new_token = generate_id();
                sqlx::query(r#"UPDATE "compose" SET "refreshToken" = $1 WHERE "composeId" = $2"#)
                    .bind(&new_token)
                    .bind(&parsed.compose_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 21. compose.deployTemplate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.deployTemplate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "service", "create")?;
                let parsed: DeployTemplateInput = parse_input(input)?;
                let template_id = parsed.id.trim().to_owned();
                if template_id.is_empty()
                    || template_id == "."
                    || template_id == ".."
                    || template_id.contains("..")
                    || !template_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    return Err(TrpcError::bad_request("Invalid template id"));
                }

                check_env_access(&svc, &org_id, &perms, &parsed.environment_id).await?;
                if let Some(ref sid) = parsed.server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?;
                }

                let project_name: String = sqlx::query_scalar(
                    r#"
                    SELECT p."name"
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE e."environmentId" = $1 AND p."organizationId" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.environment_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                let server_ip = if let Some(ref sid) = parsed.server_id {
                    sqlx::query_scalar::<_, String>(
                        r#"SELECT "ipAddress" FROM "server" WHERE "serverId" = $1 AND "organizationId" = $2 LIMIT 1"#,
                    )
                    .bind(sid)
                    .bind(&org_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .unwrap_or_else(|| "127.0.0.1".to_owned())
                } else {
                    sqlx::query_scalar::<_, Option<String>>(
                        r#"SELECT "serverIp" FROM "webServerSettings" LIMIT 1"#,
                    )
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .flatten()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "127.0.0.1".to_owned())
                };

                let (compose_file, template_toml, logo_data_url) =
                    fetch_template_bundle(&template_id, parsed.base_url.as_deref()).await?;

                let slug_base = format!("{project_name}-{template_id}")
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                    .collect::<String>()
                    .split('-')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("-");
                let slug_trimmed: String = slug_base.chars().take(48).collect();
                let suffix: String = generate_id()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .take(6)
                    .collect::<String>()
                    .to_ascii_lowercase();
                let app_name = format!(
                    "{}-{}",
                    if slug_trimmed.is_empty() {
                        "template"
                    } else {
                        &slug_trimmed
                    },
                    suffix
                );

                let (env_plain, template_domains) = extract_template_config(
                    template_toml.as_deref().unwrap_or(""),
                    &app_name,
                    &server_ip,
                );
                let env_encrypted = if env_plain.is_empty() {
                    None
                } else {
                    Some(
                        svc.cipher
                            .encrypt(&env_plain)
                            .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to encrypt template env"))?,
                    )
                };

                let compose_id = generate_id();
                let now = chrono::Utc::now().to_rfc3339();
                sqlx::query(
                    r#"
                    INSERT INTO "compose" (
                        "composeId", "name", "appName", "env", "composeFile",
                        "composeType", "sourceType", "composePath", "composeStatus",
                        "environmentId", "serverId", "createdAt", "refreshToken",
                        "icon"
                    ) VALUES (
                        $1, $2, $3, $4, $5,
                        'docker-compose'::"composeType",
                        'raw'::"sourceTypeCompose",
                        './docker-compose.yml',
                        'idle'::"applicationStatus",
                        $6, $7, $8, $9,
                        $10
                    )
                    "#,
                )
                .bind(&compose_id)
                .bind(&template_id)
                .bind(&app_name)
                .bind(env_encrypted.as_deref())
                .bind(&compose_file)
                .bind(&parsed.environment_id)
                .bind(parsed.server_id.as_deref())
                .bind(&now)
                .bind(generate_id())
                .bind(logo_data_url.as_deref())
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                crate::api::db_common::append_member_service(
                    &svc.pool,
                    &org_id,
                    &session.user_id,
                    &perms.role,
                    &compose_id,
                )
                .await?;

                let mut skipped_domains: Vec<Value> = Vec::new();
                for dom in template_domains {
                    let host = dom.host.trim();
                    let service_name = dom.service_name.trim();
                    if host.is_empty()
                        || service_name.is_empty()
                        || host.contains("${")
                        || !(1..=65535).contains(&dom.port)
                    {
                        skipped_domains.push(Value::String(host.to_owned()));
                        continue;
                    }
                    let path = if dom.path.trim().starts_with('/') {
                        dom.path.trim().to_owned()
                    } else {
                        "/".to_owned()
                    };
                    if let Err(err) = sqlx::query(
                        r#"
                        INSERT INTO "domain" (
                            "domainId", "host", "https", "port", "path",
                            "serviceName", "domainType", "composeId",
                            "certificateType", "internalPath", "stripPath",
                            "middlewares", "forwardAuthEnabled", "enabled", "createdAt"
                        ) VALUES (
                            $1, $2, false, $3, $4,
                            $5, 'compose'::"domainType", $6,
                            'none'::"certificateType", '/', false,
                            ARRAY[]::text[], false, true, $7
                        )
                        "#,
                    )
                    .bind(generate_id())
                    .bind(host)
                    .bind(dom.port)
                    .bind(&path)
                    .bind(service_name)
                    .bind(&compose_id)
                    .bind(&now)
                    .execute(&svc.pool)
                    .await
                    {
                        tracing::warn!(error = %err, host = %host, "failed to auto-create template domain");
                        skipped_domains.push(Value::String(host.to_owned()));
                    }
                }

                let row = fetch_compose_row(&svc, &compose_id).await?;
                let mut val = row_to_compose_json(
                    &row,
                    Some(&svc.cipher),
                    has_permission(&perms, "deployment", "create"),
                )?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("skippedDomains".to_owned(), Value::Array(skipped_domains));
                }
                Ok(val)
            }
        });
    }

    // 22. compose.templates
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.templates", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: TemplatesQueryInput = parse_input(input)?;
                if parsed.base_url.is_some() {
                    require_permission(&perms, "service", "create")?;
                }
                let templates = fetch_templates_catalog(parsed.base_url.as_deref()).await;
                Ok(Value::Array(templates))
            }
        });
    }

    // 23. compose.getTags
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.getTags", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: TemplatesQueryInput = parse_input(input)?;
                if parsed.base_url.is_some() {
                    require_permission(&perms, "service", "create")?;
                }
                let templates = fetch_templates_catalog(parsed.base_url.as_deref()).await;
                let mut seen = std::collections::HashSet::new();
                let mut tags = Vec::new();
                for tpl in templates {
                    if let Some(arr) = tpl.get("tags").and_then(Value::as_array) {
                        for tag in arr.iter().filter_map(Value::as_str) {
                            if seen.insert(tag.to_owned()) {
                                tags.push(Value::String(tag.to_owned()));
                            }
                        }
                    }
                }
                Ok(Value::Array(tags))
            }
        });
    }

    // 24. compose.disconnectGitProvider
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.disconnectGitProvider", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                sqlx::query(
                    r#"
                    UPDATE "compose"
                    SET
                        "repository" = NULL,
                        "branch" = NULL,
                        "owner" = NULL,
                        "githubId" = NULL,
                        "triggerType" = 'push'::"triggerType",
                        "triggerTags" = NULL,
                        "gitlabRepository" = NULL,
                        "gitlabOwner" = NULL,
                        "gitlabBranch" = NULL,
                        "gitlabId" = NULL,
                        "gitlabProjectId" = NULL,
                        "gitlabPathNamespace" = NULL,
                        "bitbucketRepository" = NULL,
                        "bitbucketOwner" = NULL,
                        "bitbucketBranch" = NULL,
                        "bitbucketId" = NULL,
                        "giteaRepository" = NULL,
                        "giteaOwner" = NULL,
                        "giteaBranch" = NULL,
                        "giteaId" = NULL,
                        "azureDevopsProject" = NULL,
                        "azureDevopsRepository" = NULL,
                        "azureDevopsBranch" = NULL,
                        "azureDevopsId" = NULL,
                        "customGitBranch" = NULL,
                        "customGitUrl" = NULL,
                        "customGitSSHKeyId" = NULL,
                        "sourceType" = 'github'::"sourceTypeCompose",
                        "watchPaths" = NULL,
                        "enableSubmodules" = false
                    WHERE "composeId" = $1
                    "#,
                )
                .bind(&parsed.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 25. compose.move
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.move", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: MoveComposeInput = parse_input(input)?;
                check_env_access(&svc, &org_id, &perms, &parsed.target_environment_id).await?;
                check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                sqlx::query(
                    r#"UPDATE "compose" SET "environmentId" = $1 WHERE "composeId" = $2"#,
                )
                .bind(&parsed.target_environment_id)
                .bind(&parsed.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let row = fetch_compose_row(&svc, &parsed.compose_id).await?;
                let can_deploy = has_permission(&perms, "deployment", "create");
                let env_cipher = if has_permission(&perms, "envVars", "read") {
                    Some(&svc.cipher)
                } else {
                    None
                };
                row_to_compose_json(&row, env_cipher, can_deploy)
            }
        });
    }

    // 26. compose.processTemplate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.processTemplate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ProcessTemplateInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let (compose_yaml, config_toml) = decode_template_base64(&parsed.base64)?;
                let envs = extract_envs_from_toml_config(&config_toml, &cmp.app_name, "127.0.0.1");

                Ok(json!({
                    "compose": compose_yaml,
                    "template": {
                        "envs": envs,
                        "mounts": [],
                        "domains": [],
                    }
                }))
            }
        });
    }

    // 27. compose.previewTemplate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.previewTemplate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "service", "create")?;
                let parsed: PreviewTemplateInput = parse_input(input)?;
                if let Some(ref sid) = parsed.server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?;
                }

                let (compose_yaml, config_toml) = decode_template_base64(&parsed.base64)?;
                let envs =
                    extract_envs_from_toml_config(&config_toml, &parsed.app_name, "127.0.0.1");

                Ok(json!({
                    "compose": compose_yaml,
                    "template": {
                        "envs": envs,
                        "mounts": [],
                        "domains": [],
                    }
                }))
            }
        });
    }

    // 28. compose.import
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.import", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ProcessTemplateInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "create",
                )
                .await?;

                let (compose_yaml, config_toml) = decode_template_base64(&parsed.base64)?;
                let envs = extract_envs_from_toml_config(&config_toml, &cmp.app_name, "127.0.0.1");
                let env_str = if envs.is_empty() {
                    None
                } else {
                    Some(envs.join("\n"))
                };
                let enc_env = encrypt_opt(&svc.cipher, env_str)?;

                sqlx::query(
                    r#"
                    UPDATE "compose"
                    SET "composeFile" = $1, "sourceType" = 'raw'::"sourceTypeCompose", "env" = $2
                    WHERE "composeId" = $3
                    "#,
                )
                .bind(&compose_yaml)
                .bind(&enc_env)
                .bind(&cmp.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!({
                    "success": true,
                    "message": "Template imported successfully",
                    "skippedDomains": [],
                }))
            }
        });
    }

    // 29. compose.cancelDeployment
    {
        let svc = Arc::clone(&services);
        router.register_mutation("compose.cancelDeployment", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "deployment",
                    "cancel",
                )
                .await?;

                let target_id = cmp.compose_id.clone();
                let _ = svc
                    .queue
                    .remove_waiting(|job| {
                        matches!(&job.target, DeploymentTarget::Compose { compose_id } if compose_id == &target_id)
                    })
                    .await;

                sqlx::query(
                    r#"
                    UPDATE "deployment"
                    SET "status" = 'cancelled'::"deploymentStatus"
                    WHERE "composeId" = $1 AND "status" = 'running'::"deploymentStatus"
                    "#,
                )
                .bind(&cmp.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"UPDATE "compose" SET "composeStatus" = 'idle'::"applicationStatus" WHERE "composeId" = $1"#,
                )
                .bind(&cmp.compose_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!({ "success": true, "message": "Deployment cancelled" }))
            }
        });
    }

    // 30. compose.search
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.search", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SearchComposeInput = parse_input(input)?;
                let limit = parsed.limit.clamp(1, 100);
                let offset = parsed.offset.max(0);

                if perms.role != "owner"
                    && perms.role != "admin"
                    && perms.accessed_services.is_empty()
                {
                    return Ok(json!({ "items": [], "total": 0 }));
                }

                let mut where_items: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                    r#"
                    SELECT
                        c."composeId", c."name", c."appName", c."description",
                        c."environmentId",
                        c."composeStatus"::text AS "composeStatus",
                        c."sourceType"::text AS "sourceType",
                        c."createdAt"
                    FROM "compose" c
                    INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = 
                    "#,
                );
                let mut where_count: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                    r#"
                    SELECT COUNT(*)::bigint AS "cnt"
                    FROM "compose" c
                    INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = 
                    "#,
                );

                where_items.push_bind(&org_id);
                where_count.push_bind(&org_id);

                if let Some(ref pid) = parsed.project_id {
                    where_items.push(r#" AND e."projectId" = "#).push_bind(pid);
                    where_count.push(r#" AND e."projectId" = "#).push_bind(pid);
                }
                if let Some(ref eid) = parsed.environment_id {
                    where_items
                        .push(r#" AND c."environmentId" = "#)
                        .push_bind(eid);
                    where_count
                        .push(r#" AND c."environmentId" = "#)
                        .push_bind(eid);
                }
                if let Some(q) = parsed.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let pat = format!("%{}%", escape_like(q));
                    for qb in [&mut where_items, &mut where_count] {
                        qb.push(r#" AND (c."name" ILIKE "#)
                            .push_bind(pat.clone())
                            .push(r#" ESCAPE '\' OR c."appName" ILIKE "#)
                            .push_bind(pat.clone())
                            .push(r#" ESCAPE '\' OR COALESCE(c."description", '') ILIKE "#)
                            .push_bind(pat.clone())
                            .push(r#" ESCAPE '\')"#);
                    }
                }
                if let Some(name) = parsed
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = format!("%{}%", escape_like(name));
                    for qb in [&mut where_items, &mut where_count] {
                        qb.push(r#" AND c."name" ILIKE "#)
                            .push_bind(pat.clone())
                            .push(r#" ESCAPE '\'"#);
                    }
                }
                if let Some(app_name) = parsed
                    .app_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = format!("%{}%", escape_like(app_name));
                    for qb in [&mut where_items, &mut where_count] {
                        qb.push(r#" AND c."appName" ILIKE "#)
                            .push_bind(pat.clone())
                            .push(r#" ESCAPE '\'"#);
                    }
                }
                if let Some(desc) = parsed
                    .description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = format!("%{}%", escape_like(desc));
                    for qb in [&mut where_items, &mut where_count] {
                        qb.push(r#" AND COALESCE(c."description", '') ILIKE "#)
                            .push_bind(pat.clone())
                            .push(r#" ESCAPE '\'"#);
                    }
                }
                if perms.role != "owner" && perms.role != "admin" {
                    for qb in [&mut where_items, &mut where_count] {
                        qb.push(r#" AND c."composeId" = ANY("#)
                            .push_bind(&perms.accessed_services)
                            .push(r#")"#);
                    }
                }

                where_items
                    .push(r#" ORDER BY c."createdAt" DESC LIMIT "#)
                    .push_bind(limit)
                    .push(r#" OFFSET "#)
                    .push_bind(offset);

                let rows = where_items
                    .build()
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let total: i64 = where_count
                    .build()
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .get("cnt");

                let items: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "composeId": r.get::<String, _>("composeId"),
                            "name": r.get::<String, _>("name"),
                            "appName": r.get::<String, _>("appName"),
                            "description": r.get::<Option<String>, _>("description"),
                            "environmentId": r.get::<String, _>("environmentId"),
                            "composeStatus": r.get::<String, _>("composeStatus"),
                            "sourceType": r.get::<String, _>("sourceType"),
                            "createdAt": r.get::<String, _>("createdAt"),
                        })
                    })
                    .collect();

                Ok(json!({ "items": items, "total": total }))
            }
        });
    }

    // 31. compose.readLogs
    {
        let svc = Arc::clone(&services);
        router.register_query("compose.readLogs", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ReadLogsInput = parse_input(input)?;
                let cmp = check_compose_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.compose_id,
                    "service",
                    "read",
                )
                .await?;

                validate_container_id(&parsed.container_id)?;
                validate_since(&parsed.since)?;
                if let Some(ref s) = parsed.search {
                    validate_log_search(s)?;
                }
                let tail = parsed.tail.clamp(1, 10000);

                // Verify container belongs to this compose project
                let owner_check = if let Some(ref server_id) = cmp.server_id {
                    let target = load_ssh_target(&svc, server_id).await?;
                    let q_cid = sq(&parsed.container_id)?;
                    let cmd = format!(
                        "docker inspect --format '{{{{index .Config.Labels \"com.docker.compose.project\"}}}}' {q_cid} 2>/dev/null || true"
                    );
                    svc.ssh
                        .exec(&target, &cmd)
                        .await
                        .map(|o| o.stdout.trim().to_owned())
                        .unwrap_or_default()
                } else {
                    run_local_cmd(
                        "docker",
                        &[
                            "inspect",
                            "--format",
                            r#"{{index .Config.Labels "com.docker.compose.project"}}"#,
                            &parsed.container_id,
                        ],
                    )
                    .await
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_default()
                };

                if owner_check != cmp.app_name {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Container does not belong to this compose",
                    ));
                }

                let tail_str = tail.to_string();
                let raw_logs = if let Some(ref server_id) = cmp.server_id {
                    let target = load_ssh_target(&svc, server_id).await?;
                    let q_cid = sq(&parsed.container_id)?;
                    let q_tail = sq(&tail_str)?;
                    let since_part = if parsed.since == "all" {
                        String::new()
                    } else {
                        format!(" --since {}", sq(&parsed.since)?)
                    };
                    let cmd = format!(
                        "docker logs --timestamps --tail {q_tail}{since_part} {q_cid} 2>&1"
                    );
                    svc.ssh
                        .exec(&target, &cmd)
                        .await
                        .map(|o| o.stdout)
                        .map_err(|e| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                format!("Failed to read logs: {e}"),
                            )
                        })?
                } else {
                    let mut args = vec!["logs", "--timestamps", "--tail", &tail_str];
                    if parsed.since != "all" {
                        args.push("--since");
                        args.push(&parsed.since);
                    }
                    args.push(&parsed.container_id);
                    run_local_cmd("docker", &args).await.map_err(|e| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to read logs: {e}"),
                        )
                    })?
                };

                let filtered = if let Some(needle) = parsed
                    .search
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let needle_lower = needle.to_ascii_lowercase();
                    raw_logs
                        .lines()
                        .filter(|line| line.to_ascii_lowercase().contains(&needle_lower))
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    raw_logs
                };

                Ok(Value::String(filtered))
            }
        });
    }
}

const DEFAULT_TEMPLATES_BASE_URL: &str =
    "https://raw.githubusercontent.com/rasyiqism/dogploy/templates";

fn resolve_templates_base_url(base_url: Option<&str>) -> String {
    base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            std::env::var("TEMPLATES_BASE_URL")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_TEMPLATES_BASE_URL.to_owned())
        .trim_end_matches('/')
        .to_owned()
}

async fn fetch_template_bundle(
    template_id: &str,
    base_url: Option<&str>,
) -> Result<(String, Option<String>, Option<String>), TrpcError> {
    let base = resolve_templates_base_url(base_url);

    let compose_url = format!("{base}/blueprints/{template_id}/docker-compose.yml");
    let toml_url = format!("{base}/blueprints/{template_id}/template.toml");

    let validated_compose = crate::api::git_http::validate_outbound_url(&compose_url, true).await?;
    let validated_toml = crate::api::git_http::validate_outbound_url(&toml_url, true).await?;
    let client = crate::api::git_http::build_http_client(std::time::Duration::from_secs(15))?;

    let compose_resp = client.get(validated_compose).send().await.map_err(|err| {
        tracing::warn!(error = %err.without_url(), "failed to fetch template docker-compose.yml");
        TrpcError::bad_request("Failed to fetch template docker-compose.yml")
    })?;
    if !compose_resp.status().is_success() {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Template files not found"));
    }
    let compose_file = compose_resp.text().await.map_err(|_| {
        TrpcError::bad_request("Failed to read template docker-compose.yml")
    })?;

    let template_toml = match client.get(validated_toml).send().await {
        Ok(r) if r.status().is_success() => r.text().await.ok(),
        _ => None,
    };

    let mut logo_data_url = None;
    let catalog = fetch_templates_catalog(base_url).await;
    if let Some(logo_name) = catalog
        .iter()
        .find(|t| t.get("id").and_then(Value::as_str) == Some(template_id))
        .and_then(|t| t.get("logo").and_then(Value::as_str))
        .filter(|name| {
            !name.is_empty()
                && !name.contains("..")
                && !name.contains('/')
                && !name.contains('\\')
        })
    {
        let logo_url = format!("{base}/blueprints/{template_id}/{logo_name}");
        if let Ok(validated_logo) =
            crate::api::git_http::validate_outbound_url(&logo_url, true).await
        {
            if let Ok(resp) = client.get(validated_logo).send().await {
                if resp.status().is_success() {
                    let ct = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned());
                    if let Ok(bytes) = resp.bytes().await {
                        if !bytes.is_empty() && bytes.len() <= 2 * 1024 * 1024 {
                            let ext = logo_name
                                .rsplit('.')
                                .next()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let mime = ct
                                .filter(|m| m.starts_with("image/"))
                                .or_else(|| match ext.as_str() {
                                    "png" => Some("image/png".to_owned()),
                                    "jpg" | "jpeg" => Some("image/jpeg".to_owned()),
                                    "svg" => Some("image/svg+xml".to_owned()),
                                    "webp" => Some("image/webp".to_owned()),
                                    "gif" => Some("image/gif".to_owned()),
                                    _ => None,
                                });
                            if let Some(m) = mime {
                                use base64::Engine as _;
                                logo_data_url = Some(format!(
                                    "data:{m};base64,{}",
                                    base64::engine::general_purpose::STANDARD.encode(&bytes)
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok((compose_file, template_toml, logo_data_url))
}

fn expand_template_expr(expr: &str, app_name: &str, server_ip: &str) -> Option<String> {
    use base64::Engine as _;
    use rand::RngCore as _;

    let (kind, arg) = match expr.split_once(':') {
        Some((k, a)) => (k.trim(), Some(a.trim())),
        None => (expr.trim(), None),
    };
    let parse_len = |default: usize| -> usize {
        arg.and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(default)
            .clamp(1, 512)
    };
    let mut rng = rand::thread_rng();

    match kind {
        "domain" => Some(format!(
            "{app_name}-{}.traefik.me",
            server_ip.replace('.', "-")
        )),
        "password" => {
            const ALPHABET: &[u8] =
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            let len = parse_len(32);
            let mut out = String::with_capacity(len);
            let mut buf = [0u8; 1];
            for _ in 0..len {
                rng.fill_bytes(&mut buf);
                out.push(ALPHABET[(buf[0] as usize) % ALPHABET.len()] as char);
            }
            Some(out)
        }
        "base64" => {
            let nbytes = parse_len(32);
            let mut buf = vec![0u8; nbytes];
            rng.fill_bytes(&mut buf);
            Some(base64::engine::general_purpose::STANDARD.encode(buf))
        }
        "hash" => {
            let len = parse_len(32);
            let nbytes = len.div_ceil(2);
            let mut buf = vec![0u8; nbytes];
            rng.fill_bytes(&mut buf);
            let mut h = hex::encode(buf);
            h.truncate(len);
            Some(h)
        }
        "jwt" => {
            let nbytes = parse_len(48);
            let mut buf = vec![0u8; nbytes];
            rng.fill_bytes(&mut buf);
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
        }
        "uuid" => {
            let mut buf = [0u8; 16];
            rng.fill_bytes(&mut buf);
            buf[6] = (buf[6] & 0x0f) | 0x40;
            buf[8] = (buf[8] & 0x3f) | 0x80;
            Some(format!(
                "{}-{}-{}-{}-{}",
                hex::encode(&buf[0..4]),
                hex::encode(&buf[4..6]),
                hex::encode(&buf[6..8]),
                hex::encode(&buf[8..10]),
                hex::encode(&buf[10..16]),
            ))
        }
        "username" => {
            let mut buf = [0u8; 4];
            rng.fill_bytes(&mut buf);
            Some(format!("user_{}", hex::encode(buf)))
        }
        "email" => Some(format!(
            "admin@{app_name}-{}.traefik.me",
            server_ip.replace('.', "-")
        )),
        "randomPort" => {
            let mut buf = [0u8; 2];
            rng.fill_bytes(&mut buf);
            let port = 10000 + (u16::from_le_bytes(buf) as usize % 50000);
            Some(port.to_string())
        }
        "timestamps" => Some(chrono::Utc::now().timestamp().to_string()),
        _ => None,
    }
}

fn replace_template_placeholders<F>(input: &str, mut resolve: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        if let Some(end) = after_start.find('}') {
            let expr = &after_start[..end];
            if let Some(val) = resolve(expr) {
                out.push_str(&val);
            } else {
                out.push_str(&rest[start..start + 2 + end + 1]);
            }
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TemplateDomainSpec {
    service_name: String,
    port: i32,
    host: String,
    path: String,
}

#[cfg(test)]
fn extract_template_env_lines(toml: &str, app_name: &str, server_ip: &str) -> String {
    extract_template_config(toml, app_name, server_ip).0
}

fn extract_template_config(
    toml: &str,
    app_name: &str,
    server_ip: &str,
) -> (String, Vec<TemplateDomainSpec>) {
    let mut vars: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    vars.insert("APP_NAME".to_owned(), app_name.to_owned());
    let mut env_lines: Vec<String> = Vec::new();
    let mut raw_domains: Vec<std::collections::BTreeMap<String, String>> = Vec::new();
    let mut section = "";
    let mut in_env_array = false;

    for raw_line in toml.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').trim();
            in_env_array = false;
            if section == "config.domains" && line.starts_with("[[") {
                raw_domains.push(std::collections::BTreeMap::new());
            }
            continue;
        }
        if in_env_array {
            if let Some(before_end) = line.strip_suffix(']') {
                let item = before_end.trim().trim_end_matches(',').trim_matches('"').trim_matches('\'');
                if !item.is_empty() {
                    env_lines.push(item.to_owned());
                }
                in_env_array = false;
            } else {
                let item = line.trim_end_matches(',').trim_matches('"').trim_matches('\'');
                if !item.is_empty() {
                    env_lines.push(item.to_owned());
                }
            }
            continue;
        }
        if section == "variables" {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let raw_val = v.trim().trim_matches('"').trim_matches('\'');
                if !key.is_empty() {
                    let expanded = replace_template_placeholders(raw_val, |expr| {
                        expand_template_expr(expr, app_name, server_ip)
                    });
                    vars.insert(key.to_owned(), expanded);
                }
            }
        } else if section == "config" && line.starts_with("env") {
            if let Some((_, rhs)) = line.split_once('=') {
                let rhs = rhs.trim();
                if let Some(inner) = rhs.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    for part in inner.split(',') {
                        let item = part.trim().trim_matches('"').trim_matches('\'');
                        if !item.is_empty() {
                            env_lines.push(item.to_owned());
                        }
                    }
                } else if rhs == "[" {
                    in_env_array = true;
                }
            }
        } else if section == "config.env" {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if !key.is_empty() {
                    env_lines.push(format!("{key}={val}"));
                }
            }
        } else if section == "config.domains" {
            if let Some((k, v)) = line.split_once('=') {
                if let Some(current) = raw_domains.last_mut() {
                    let key = k.trim().to_owned();
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_owned();
                    if !key.is_empty() {
                        current.insert(key, val);
                    }
                }
            }
        }
    }

    // Second pass: resolve cross-references between [variables] (e.g. api_domain = "api.${main_domain}").
    let var_keys: Vec<String> = vars.keys().cloned().collect();
    for _ in 0..3 {
        let snapshot = vars.clone();
        let mut changed = false;
        for key in &var_keys {
            if let Some(current) = vars.get(key).cloned() {
                if current.contains("${") {
                    let next = replace_template_placeholders(&current, |expr| {
                        snapshot.get(expr.trim()).cloned()
                    });
                    if next != current {
                        vars.insert(key.clone(), next);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut out = Vec::new();
    for line in env_lines {
        let resolved = replace_template_placeholders(&line, |expr| {
            vars.get(expr.trim())
                .cloned()
                .or_else(|| expand_template_expr(expr, app_name, server_ip))
        });
        out.push(resolved);
    }

    let mut domains = Vec::new();
    for d in raw_domains {
        let service_name = d.get("serviceName").cloned().unwrap_or_default();
        let port = d
            .get("port")
            .and_then(|p| p.parse::<i32>().ok())
            .unwrap_or(0);
        let raw_host = d
            .get("host")
            .cloned()
            .unwrap_or_else(|| "${domain}".to_owned());
        let host = replace_template_placeholders(&raw_host, |expr| {
            vars.get(expr.trim())
                .cloned()
                .or_else(|| expand_template_expr(expr, app_name, server_ip))
        });
        let path = d.get("path").cloned().unwrap_or_else(|| "/".to_owned());
        if !service_name.is_empty() && port > 0 && !host.is_empty() {
            domains.push(TemplateDomainSpec {
                service_name,
                port,
                host,
                path,
            });
        }
    }

    (out.join("\n"), domains)
}

async fn fetch_templates_catalog(base_url: Option<&str>) -> Vec<Value> {
    let base = resolve_templates_base_url(base_url);
    let url = format!("{base}/meta.json");
    let validated = match crate::api::git_http::validate_outbound_url(&url, true).await {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!(error = %err.message, "rejected templates catalog URL");
            return Vec::new();
        }
    };
    let client = match crate::api::git_http::build_http_client(std::time::Duration::from_secs(10)) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(error = %err.message, "failed to build templates HTTP client");
            return Vec::new();
        }
    };
    let resp = match client.get(validated).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::warn!(status = %r.status(), "templates catalog request failed");
            return Vec::new();
        }
        Err(err) => {
            tracing::warn!(error = %err.without_url(), "failed to fetch templates catalog");
            return Vec::new();
        }
    };
    let items: Vec<Value> = match resp.json().await {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "failed to parse templates catalog JSON");
            return Vec::new();
        }
    };
    items
        .into_iter()
        .map(|t| {
            let mut out = serde_json::Map::new();
            for k in ["id", "name", "description", "version", "logo", "links", "tags"] {
                if let Some(v) = t.get(k) {
                    out.insert(k.to_owned(), v.clone());
                }
            }
            if !out.contains_key("tags") {
                out.insert("tags".to_owned(), Value::Array(Vec::new()));
            }
            Value::Object(out)
        })
        .collect()
}

async fn enrich_compose_relations(
    pool: &sqlx::PgPool,
    row: &PgRow,
    obj: &mut serde_json::Map<String, Value>,
) -> Result<(), TrpcError> {
    let compose_id: String = row.get("composeId");
    let env_id: String = row.get("environmentId");
    let server_id: Option<String> = row.get("serverId");

    let list_json = |sql: &'static str, id: String| async move {
        let val: Value = sqlx::query_scalar(sql)
            .bind(id)
            .fetch_one(pool)
            .await
            .map_err(map_db_err)?;
        Ok::<Value, TrpcError>(val)
    };

    let (domains, deployments, mounts, backups) = tokio::try_join!(
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(d)), '[]'::json) FROM "domain" d WHERE d."composeId" = $1"#,
            compose_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(dp) ORDER BY dp."createdAt" DESC), '[]'::json) FROM "deployment" dp WHERE dp."composeId" = $1"#,
            compose_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(m)), '[]'::json) FROM "mount" m WHERE m."composeId" = $1"#,
            compose_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(b)), '[]'::json) FROM "backup" b WHERE b."composeId" = $1"#,
            compose_id,
        ),
    )?;

    obj.insert("domains".to_owned(), domains);
    obj.insert("deployments".to_owned(), deployments);
    obj.insert("mounts".to_owned(), mounts);
    obj.insert("backups".to_owned(), backups);

    let environment: Option<Value> = sqlx::query_scalar(
        r#"
        SELECT to_jsonb(e) || jsonb_build_object('project', to_jsonb(pr))
        FROM "environment" e
        INNER JOIN "project" pr ON pr."projectId" = e."projectId"
        WHERE e."environmentId" = $1
        LIMIT 1
        "#,
    )
    .bind(&env_id)
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;
    obj.insert("environment".to_owned(), environment.unwrap_or(Value::Null));

    let server: Option<Value> = match server_id {
        Some(ref sid) => sqlx::query_scalar(
            r#"SELECT to_jsonb(s) - 'agentConfig' - 'command' FROM "server" s WHERE s."serverId" = $1 LIMIT 1"#,
        )
        .bind(sid)
        .fetch_optional(pool)
        .await
        .map_err(map_db_err)?,
        None => None,
    };
    obj.insert("server".to_owned(), server.unwrap_or(Value::Null));

    for (key, fk_col, table, pk_col, drop_cols) in [
        (
            "github",
            "githubId",
            "github",
            "githubId",
            "- 'githubClientSecret' - 'githubPrivateKey' - 'githubWebhookSecret'",
        ),
        (
            "gitlab",
            "gitlabId",
            "gitlab",
            "gitlabId",
            "- 'secret' - 'access_token' - 'refresh_token'",
        ),
        (
            "bitbucket",
            "bitbucketId",
            "bitbucket",
            "bitbucketId",
            "- 'appPassword' - 'apiToken'",
        ),
        (
            "gitea",
            "giteaId",
            "gitea",
            "giteaId",
            "- 'client_secret' - 'access_token' - 'refresh_token'",
        ),
        (
            "azureDevops",
            "azureDevopsId",
            "azure_devops",
            "azureDevopsId",
            "- 'personalAccessToken'",
        ),
    ] {
        let fk: Option<String> = row.try_get(fk_col).ok().flatten();
        let nested: Option<Value> = match fk {
            Some(ref id) => {
                let sql = format!(
                    r#"SELECT to_jsonb(t) {drop_cols} FROM "{table}" t WHERE t."{pk_col}" = $1 LIMIT 1"#
                );
                sqlx::query_scalar(&sql)
                    .bind(id)
                    .fetch_optional(pool)
                    .await
                    .map_err(map_db_err)?
            }
            None => None,
        };
        obj.insert(key.to_owned(), nested.unwrap_or(Value::Null));
    }

    Ok(())
}

#[cfg(test)]
mod template_env_tests {
    use super::extract_template_env_lines;

    #[test]
    fn expands_9router_variables_and_cross_references() {
        let toml = r#"
[variables]
main_domain = "${domain}"
api_domain = "api.${main_domain}"
jwt_secret = "${password:64}"
initial_password = "${password:32}"
api_key_secret = "${base64:24}"
machine_id_salt = "${hash:16}"
instance_id = "${uuid}"

[config]
env = [
  "ROUTER_HOST=${main_domain}",
  "API_HOST=${api_domain}",
  "JWT_SECRET=${jwt_secret}",
  "INITIAL_PASSWORD=${initial_password}",
  "API_KEY_SECRET=${api_key_secret}",
  "MACHINE_ID_SALT=${machine_id_salt}",
  "INSTANCE_ID=${instance_id}",
]
"#;
        let out = extract_template_env_lines(toml, "my-9router", "127.0.0.1");
        let map: std::collections::BTreeMap<&str, &str> = out
            .lines()
            .filter_map(|l| l.split_once('='))
            .collect();

        assert_eq!(map.get("ROUTER_HOST"), Some(&"my-9router-127-0-0-1.traefik.me"));
        assert_eq!(map.get("API_HOST"), Some(&"api.my-9router-127-0-0-1.traefik.me"));
        assert_eq!(map["JWT_SECRET"].len(), 64);
        assert_eq!(map["INITIAL_PASSWORD"].len(), 32);
        assert_eq!(map["API_KEY_SECRET"].len(), 32);
        assert_eq!(map["MACHINE_ID_SALT"].len(), 16);
        assert_eq!(map["INSTANCE_ID"].len(), 36);
        assert!(!out.contains("${"));
    }

    #[test]
    fn extracts_template_domains_matching_env_host() {
        let toml = r#"
[variables]
main_domain = "${domain}"

[config]
env = [
  "ROUTER_HOST=${main_domain}",
]

[[config.domains]]
serviceName = "9router"
port = 20128
host = "${main_domain}"
"#;
        let (env, domains) = super::extract_template_config(toml, "my-9router", "127.0.0.1");
        assert_eq!(env, "ROUTER_HOST=my-9router-127-0-0-1.traefik.me");
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].service_name, "9router");
        assert_eq!(domains[0].port, 20128);
        assert_eq!(domains[0].host, "my-9router-127-0-0-1.traefik.me");
        assert_eq!(domains[0].path, "/");
    }

    #[test]
    fn parses_config_env_table_format_like_affinepro() {
        let toml = r#"
[variables]
main_domain = "${domain}"
postgres_password = "${password:16}"
redis_password = "${password:16}"
mailer_port = "587"

[[config.domains]]
serviceName = "affinepro"
port = 3010
host = "${main_domain}"

[config.env]
DOMAIN = "${main_domain}"
POSTGRES_PASSWORD = "${postgres_password}"
REDIS_PASSWORD = "${redis_password}"
MAILER_PORT = "${mailer_port}"
"#;
        let (env, domains) = super::extract_template_config(toml, "my-affinepro", "127.0.0.1");
        let map: std::collections::BTreeMap<&str, &str> = env
            .lines()
            .filter_map(|l| l.split_once('='))
            .collect();
        assert_eq!(map.get("DOMAIN"), Some(&"my-affinepro-127-0-0-1.traefik.me"));
        assert_eq!(map["POSTGRES_PASSWORD"].len(), 16);
        assert_eq!(map["REDIS_PASSWORD"].len(), 16);
        assert_eq!(map.get("MAILER_PORT"), Some(&"587"));
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].service_name, "affinepro");
        assert_eq!(domains[0].port, 3010);
    }
}
