//! Port of upstream `application` tRPC router (36/36 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx`, verifies owning
//!   project/environment/service/server membership and `MemberPermissions` BEFORE
//!   any DB mutation, secret read, queue enqueue, filesystem op, or SSH command.
//! - Sensitive fields (`env`, `buildArgs`, `buildSecrets`, `previewEnv`,
//!   `previewBuildArgs`, `previewBuildSecrets`, `password`) are encrypted with
//!   `FieldCipher::encrypt` (`enc:v1:`) on write and decrypted on read; decrypt
//!   failures fail closed with a redacted `INTERNAL_SERVER_ERROR` (never leaking
//!   raw `enc:v1:` ciphertext).
//! - `deploy`, `redeploy`, `deployNginxQuickstart`, and `dropDeployment` insert
//!   a `"deployment"` row and enqueue non-blocking onto `services.queue`.
//! - `search` escapes SQL LIKE wildcards (`\`, `%`, `_`) with `ESCAPE '\'`.
//! - Dynamic shell arguments are quoted with `dogploy_runtime::shell_quote`,
//!   and Traefik config writes go over stdin / local atomic temp files.
//! - No proprietary forward-auth or resource-limit-profile code is included.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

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
use crate::deployer::{resolve_log_file_path, validate_safe_segment};

const LOCAL_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_REMOTE_BASE: &str = "/etc/dokploy";

const APPLICATION_COLS: &str = r#"
    a."applicationId", a."name", a."appName", a."description",
    a."env", a."previewEnv", a."watchPaths",
    a."previewBuildArgs", a."previewBuildSecrets", a."previewLabels",
    a."previewWildcard", a."previewPort", a."previewHttps", a."previewPath",
    a."certificateType"::text AS "certificateType", a."previewCustomCertResolver",
    a."previewLimit", a."previewForwardAuthEnabled",
    a."isPreviewDeploymentsActive", a."previewRequireCollaboratorPermissions",
    a."previewIsolatedVolumes", a."rollbackActive",
    a."buildArgs", a."buildSecrets",
    a."memoryReservation", a."memoryLimit", a."cpuReservation",
    a."cpuLimit", a."shmSize", a."command", a."args", a."icon",
    a."refreshToken", a."sourceType"::text AS "sourceType", a."cleanCache",
    a."repository", a."owner", a."branch", a."buildPath",
    a."triggerType"::text AS "triggerType", a."triggerTags", a."autoDeploy",
    a."gitlabProjectId", a."gitlabRepository", a."gitlabOwner", a."gitlabBranch",
    a."gitlabBuildPath", a."gitlabPathNamespace",
    a."giteaRepository", a."giteaOwner", a."giteaBranch", a."giteaBuildPath",
    a."bitbucketRepository", a."bitbucketRepositorySlug", a."bitbucketOwner",
    a."bitbucketBranch", a."bitbucketBuildPath",
    a."azureDevopsProject", a."azureDevopsRepository", a."azureDevopsBranch",
    a."azureDevopsBuildPath",
    a."username", a."password", a."dockerImage", a."registryUrl",
    a."customGitUrl", a."customGitBranch", a."customGitBuildPath", a."customGitSSHKeyId",
    a."enableSubmodules", a."dockerfile", a."dockerContextPath", a."dockerBuildStage",
    a."dropBuildPath",
    a."healthCheckSwarm", a."restartPolicySwarm", a."placementSwarm",
    a."updateConfigSwarm", a."rollbackConfigSwarm", a."modeSwarm",
    a."labelsSwarm", a."networkSwarm", a."stopGracePeriodSwarm",
    a."endpointSpecSwarm", a."logDriverSwarm", a."ulimitsSwarm",
    a."replicas", a."applicationStatus"::text AS "applicationStatus",
    a."buildType"::text AS "buildType", a."railpackVersion", a."herokuVersion",
    a."publishDirectory", a."isStaticSpa", a."createEnvFile", a."createdAt",
    a."registryId", a."rollbackRegistryId", a."environmentId", a."assignedTo",
    a."githubId", a."gitlabId", a."giteaId", a."bitbucketId", a."azureDevopsId",
    a."serverId", a."buildServerId", a."buildRegistryId",
    a."networkIds", a."detachDokployNetwork"
"#;

#[derive(Debug, Clone)]
struct AppCtx {
    application_id: String,
    app_name: String,
    server_id: Option<String>,
    build_server_id: Option<String>,
    application_status: String,
    replicas: i32,
}

async fn load_app_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    application_id: &str,
    resource: &str,
    action: &str,
) -> Result<AppCtx, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            a."applicationId",
            a."appName",
            a."serverId",
            a."buildServerId",
            a."applicationStatus"::text AS "applicationStatus",
            a."replicas",
            e."environmentId",
            p."projectId",
            p."organizationId"
        FROM "application" a
        INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE a."applicationId" = $1
        LIMIT 1
        "#,
    )
    .bind(application_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Application not found",
        ));
    };

    let app_org_id: String = row.get("organizationId");
    if app_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this application",
        ));
    }

    require_permission(perms, resource, action)?;

    match perms.role.as_str() {
        "owner" | "admin" => {}
        "member" => {
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if !can_access_project(perms, &project_id)
                || !can_access_environment(perms, &env_id)
                || !perms.accessed_services.iter().any(|id| id == application_id)
            {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You are not authorized to access this application",
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not authorized to access this application",
            ));
        }
    }

    Ok(AppCtx {
        application_id: row.get("applicationId"),
        app_name: row.get("appName"),
        server_id: row.get("serverId"),
        build_server_id: row.get("buildServerId"),
        application_status: row.get("applicationStatus"),
        replicas: row.get("replicas"),
    })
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

fn sq(s: &str) -> Result<String, TrpcError> {
    shell_quote(s).map_err(|_| TrpcError::bad_request("Invalid shell argument"))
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
    let private_key_pem = services
        .cipher
        .decrypt(&enc_key)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to decrypt SSH key"))?;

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

fn encrypt_opt(cipher: &FieldCipher, value: Option<String>) -> Result<Option<String>, TrpcError> {
    match value {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(Some(String::new())),
        Some(s) => cipher
            .encrypt(&s)
            .map(Some)
            .map_err(|_| {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to encrypt application secret",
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
            tracing::error!("failed to decrypt application secret field");
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to decrypt application secret",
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
        slug = "app".to_owned();
    }
    let suffix = generate_id()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect::<String>()
        .to_ascii_lowercase();
    format!("{slug}-{suffix}")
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

fn validate_build_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "dockerfile" => Ok("dockerfile"),
        "heroku_buildpacks" => Ok("heroku_buildpacks"),
        "paketo_buildpacks" => Ok("paketo_buildpacks"),
        "nixpacks" => Ok("nixpacks"),
        "static" => Ok("static"),
        "railpack" => Ok("railpack"),
        _ => Err(TrpcError::bad_request(format!("Invalid buildType: {raw}"))),
    }
}

fn validate_trigger_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "push" => Ok("push"),
        "tag" => Ok("tag"),
        _ => Err(TrpcError::bad_request(format!("Invalid triggerType: {raw}"))),
    }
}

fn validate_safe_build_path(raw: &str) -> Result<(), TrpcError> {
    if raw.contains('\0') || raw.contains("..") {
        return Err(TrpcError::bad_request("Invalid build path"));
    }
    Ok(())
}

async fn verify_registry_org(
    services: &AppServices,
    org_id: &str,
    registry_id: &str,
) -> Result<(), TrpcError> {
    let reg_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "registry" WHERE "registryId" = $1 LIMIT 1"#,
    )
    .bind(registry_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(reg_org_id) = reg_org else {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this registry",
        ));
    };
    if reg_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this registry",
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

fn row_to_application_json(
    row: &PgRow,
    cipher: Option<&FieldCipher>,
    can_read_password: bool,
    can_read_refresh_token: bool,
) -> Result<Value, TrpcError> {
    row_to_application_json_gated(row, cipher, cipher.is_some(), can_read_password, can_read_refresh_token)
}

fn row_to_application_json_gated(
    row: &PgRow,
    cipher: Option<&FieldCipher>,
    can_read_env: bool,
    can_read_password: bool,
    can_read_refresh_token: bool,
) -> Result<Value, TrpcError> {
    let get_secret = |col: &str| -> Result<Option<String>, TrpcError> {
        let raw: Option<String> = row.get(col);
        match cipher {
            Some(c) => decrypt_opt_fail_closed(c, raw),
            None => Ok(redact_opt(raw)),
        }
    };
    let get_env_secret = |col: &str| -> Result<Option<String>, TrpcError> {
        let raw: Option<String> = row.get(col);
        if !can_read_env {
            return Ok(redact_opt(raw));
        }
        match cipher {
            Some(c) => decrypt_opt_fail_closed(c, raw),
            None => Ok(redact_opt(raw)),
        }
    };

    let env = get_env_secret("env")?;
    let preview_env = get_env_secret("previewEnv")?;
    let build_args = get_env_secret("buildArgs")?;
    let build_secrets = get_env_secret("buildSecrets")?;
    let preview_build_args = get_env_secret("previewBuildArgs")?;
    let preview_build_secrets = get_env_secret("previewBuildSecrets")?;
    let password = if can_read_password {
        get_secret("password")?
    } else {
        None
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
    ins!("applicationId", String);
    ins!("name", String);
    ins!("appName", String);
    ins!("description", Option<String>);
    m.insert("env".to_owned(), json!(env));
    m.insert("previewEnv".to_owned(), json!(preview_env));
    ins!("watchPaths", Option<Vec<String>>);
    m.insert("previewBuildArgs".to_owned(), json!(preview_build_args));
    m.insert("previewBuildSecrets".to_owned(), json!(preview_build_secrets));
    ins!("previewLabels", Option<Vec<String>>);
    ins!("previewWildcard", Option<String>);
    ins!("previewPort", Option<i32>);
    ins!("previewHttps", bool);
    ins!("previewPath", Option<String>);
    ins!("certificateType", String);
    ins!("previewCustomCertResolver", Option<String>);
    ins!("previewLimit", Option<i32>);
    ins!("previewForwardAuthEnabled", bool);
    ins!("isPreviewDeploymentsActive", Option<bool>);
    ins!("previewRequireCollaboratorPermissions", Option<bool>);
    ins!("previewIsolatedVolumes", bool);
    ins!("rollbackActive", Option<bool>);
    m.insert("buildArgs".to_owned(), json!(build_args));
    m.insert("buildSecrets".to_owned(), json!(build_secrets));
    ins!("memoryReservation", Option<String>);
    ins!("memoryLimit", Option<String>);
    ins!("cpuReservation", Option<String>);
    ins!("cpuLimit", Option<String>);
    ins!("shmSize", Option<String>);
    ins!("command", Option<String>);
    ins!("args", Option<Vec<String>>);
    ins!("icon", Option<String>);
    m.insert("refreshToken".to_owned(), json!(refresh_token));
    ins!("sourceType", String);
    ins!("cleanCache", Option<bool>);
    ins!("repository", Option<String>);
    ins!("owner", Option<String>);
    ins!("branch", Option<String>);
    ins!("buildPath", Option<String>);
    ins!("triggerType", Option<String>);
    ins!("triggerTags", Option<Vec<String>>);
    ins!("autoDeploy", Option<bool>);
    ins!("gitlabProjectId", Option<i32>);
    ins!("gitlabRepository", Option<String>);
    ins!("gitlabOwner", Option<String>);
    ins!("gitlabBranch", Option<String>);
    ins!("gitlabBuildPath", Option<String>);
    ins!("gitlabPathNamespace", Option<String>);
    ins!("giteaRepository", Option<String>);
    ins!("giteaOwner", Option<String>);
    ins!("giteaBranch", Option<String>);
    ins!("giteaBuildPath", Option<String>);
    ins!("bitbucketRepository", Option<String>);
    ins!("bitbucketRepositorySlug", Option<String>);
    ins!("bitbucketOwner", Option<String>);
    ins!("bitbucketBranch", Option<String>);
    ins!("bitbucketBuildPath", Option<String>);
    ins!("azureDevopsProject", Option<String>);
    ins!("azureDevopsRepository", Option<String>);
    ins!("azureDevopsBranch", Option<String>);
    ins!("azureDevopsBuildPath", Option<String>);
    ins!("username", Option<String>);
    m.insert("password".to_owned(), json!(password));
    ins!("dockerImage", Option<String>);
    ins!("registryUrl", Option<String>);
    ins!("customGitUrl", Option<String>);
    ins!("customGitBranch", Option<String>);
    ins!("customGitBuildPath", Option<String>);
    ins!("customGitSSHKeyId", Option<String>);
    ins!("enableSubmodules", bool);
    ins!("dockerfile", Option<String>);
    ins!("dockerContextPath", Option<String>);
    ins!("dockerBuildStage", Option<String>);
    ins!("dropBuildPath", Option<String>);
    ins!("healthCheckSwarm", Option<Value>);
    ins!("restartPolicySwarm", Option<Value>);
    ins!("placementSwarm", Option<Value>);
    ins!("updateConfigSwarm", Option<Value>);
    ins!("rollbackConfigSwarm", Option<Value>);
    ins!("modeSwarm", Option<Value>);
    ins!("labelsSwarm", Option<Value>);
    ins!("networkSwarm", Option<Value>);
    ins!("stopGracePeriodSwarm", Option<i64>);
    ins!("endpointSpecSwarm", Option<Value>);
    ins!("logDriverSwarm", Option<Value>);
    ins!("ulimitsSwarm", Option<Value>);
    ins!("replicas", i32);
    ins!("applicationStatus", String);
    ins!("buildType", String);
    ins!("railpackVersion", Option<String>);
    ins!("herokuVersion", Option<String>);
    ins!("publishDirectory", Option<String>);
    ins!("isStaticSpa", Option<bool>);
    ins!("createEnvFile", bool);
    ins!("createdAt", String);
    ins!("registryId", Option<String>);
    ins!("rollbackRegistryId", Option<String>);
    ins!("environmentId", String);
    ins!("assignedTo", Option<String>);
    ins!("githubId", Option<String>);
    ins!("gitlabId", Option<String>);
    ins!("giteaId", Option<String>);
    ins!("bitbucketId", Option<String>);
    ins!("azureDevopsId", Option<String>);
    ins!("serverId", Option<String>);
    ins!("buildServerId", Option<String>);
    ins!("buildRegistryId", Option<String>);
    ins!("networkIds", Option<Vec<String>>);
    ins!("detachDokployNetwork", bool);
    Ok(Value::Object(m))
}

async fn fetch_application_row(services: &AppServices, app_id: &str) -> Result<PgRow, TrpcError> {
    let sql = format!(
        r#"SELECT {APPLICATION_COLS} FROM "application" a WHERE a."applicationId" = $1 LIMIT 1"#
    );
    sqlx::query(&sql)
        .bind(app_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Application not found"))
}

async fn enqueue_app_deployment(
    services: &AppServices,
    app: &AppCtx,
    title: &str,
    description: &str,
    job_type: &str,
) -> Result<String, TrpcError> {
    validate_safe_segment(&app.app_name, "appName").map_err(TrpcError::bad_request)?;
    let deployment_id = generate_id();
    let log_path = resolve_log_file_path(&services.paths, &app.app_name, &deployment_id)
        .map_err(TrpcError::bad_request)?;
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "description", "status", "logPath",
            "applicationId", "serverId", "buildServerId", "createdAt"
        )
        VALUES ($1, $2, $3, 'running'::"deploymentStatus", $4, $5, $6, $7, $8)
        "#,
    )
    .bind(&deployment_id)
    .bind(title)
    .bind(description)
    .bind(log_path.to_string_lossy().as_ref())
    .bind(&app.application_id)
    .bind(&app.server_id)
    .bind(&app.build_server_id)
    .bind(&now_str)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    let job = DeploymentJob {
        server_id: app.server_id.clone(),
        target: DeploymentTarget::Application {
            application_id: app.application_id.clone(),
        },
        payload: json!({
            "deploymentId": deployment_id,
            "applicationId": app.application_id,
            "title": title,
            "description": description,
            "type": job_type,
            "applicationType": "application",
            "server": app.server_id.is_some(),
            "serverId": app.server_id,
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

async fn run_shell_on_target(
    services: &AppServices,
    server_id: Option<&str>,
    cmd: &str,
) -> Result<String, TrpcError> {
    if let Some(sid) = server_id {
        let target = load_ssh_target(services, sid).await?;
        let out = services
            .ssh
            .exec(&target, cmd)
            .await
            .map_err(|e| TrpcError::new(TrpcErrorCode::InternalServerError, e.to_string()))?;
        if out.exit_code == 0 {
            Ok(out.stdout)
        } else {
            Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Remote command failed",
            ))
        }
    } else {
        let out = tokio::time::timeout(
            LOCAL_CMD_TIMEOUT,
            Command::new("sh")
                .args(["-c", cmd])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command timed out"))?
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command failed"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Local command failed",
            ))
        }
    }
}

fn traefik_config_path(services: &AppServices, app_name: &str) -> Result<PathBuf, TrpcError> {
    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
    Ok(services
        .paths
        .dynamic_traefik_path()
        .join(format!("{app_name}.yml")))
}

// ---------------------------------------------------------------------------
// Input DTOs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppIdInput {
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    environment_id: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuickstartInput {
    environment_id: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeployInput {
    application_id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveEnvInput {
    application_id: String,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    build_args: Option<String>,
    #[serde(default)]
    build_secrets: Option<String>,
    #[serde(default = "default_true")]
    create_env_file: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveBuildTypeInput {
    application_id: String,
    build_type: String,
    #[serde(default)]
    dockerfile: Option<String>,
    #[serde(default)]
    publish_directory: Option<String>,
    #[serde(default)]
    docker_context_path: Option<String>,
    #[serde(default)]
    docker_build_stage: Option<String>,
    #[serde(default)]
    heroku_version: Option<String>,
    #[serde(default)]
    is_static_spa: Option<bool>,
    #[serde(default)]
    railpack_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveGithubInput {
    application_id: String,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    build_path: Option<String>,
    #[serde(default)]
    github_id: Option<String>,
    #[serde(default)]
    watch_paths: Option<Vec<String>>,
    #[serde(default)]
    trigger_type: Option<String>,
    #[serde(default)]
    trigger_tags: Option<Vec<String>>,
    #[serde(default)]
    enable_submodules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveGitlabInput {
    application_id: String,
    #[serde(default)]
    gitlab_repository: Option<String>,
    #[serde(default)]
    gitlab_owner: Option<String>,
    #[serde(default)]
    gitlab_branch: Option<String>,
    #[serde(default)]
    gitlab_build_path: Option<String>,
    #[serde(default)]
    gitlab_id: Option<String>,
    #[serde(default)]
    gitlab_project_id: Option<i32>,
    #[serde(default)]
    gitlab_path_namespace: Option<String>,
    #[serde(default)]
    watch_paths: Option<Vec<String>>,
    #[serde(default)]
    enable_submodules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveBitbucketInput {
    application_id: String,
    #[serde(default)]
    bitbucket_repository: Option<String>,
    #[serde(default)]
    bitbucket_repository_slug: Option<String>,
    #[serde(default)]
    bitbucket_owner: Option<String>,
    #[serde(default)]
    bitbucket_branch: Option<String>,
    #[serde(default)]
    bitbucket_build_path: Option<String>,
    #[serde(default)]
    bitbucket_id: Option<String>,
    #[serde(default)]
    watch_paths: Option<Vec<String>>,
    #[serde(default)]
    enable_submodules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveGiteaInput {
    application_id: String,
    #[serde(default)]
    gitea_repository: Option<String>,
    #[serde(default)]
    gitea_owner: Option<String>,
    #[serde(default)]
    gitea_branch: Option<String>,
    #[serde(default)]
    gitea_build_path: Option<String>,
    #[serde(default)]
    gitea_id: Option<String>,
    #[serde(default)]
    watch_paths: Option<Vec<String>>,
    #[serde(default)]
    enable_submodules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveAzureDevopsInput {
    application_id: String,
    #[serde(default)]
    azure_devops_project: Option<String>,
    #[serde(default)]
    azure_devops_repository: Option<String>,
    #[serde(default)]
    azure_devops_branch: Option<String>,
    #[serde(default)]
    azure_devops_build_path: Option<String>,
    #[serde(default)]
    azure_devops_id: Option<String>,
    #[serde(default)]
    enable_submodules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveDockerInput {
    application_id: String,
    #[serde(default)]
    docker_image: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    registry_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveGitInput {
    application_id: String,
    #[serde(default)]
    custom_git_branch: Option<String>,
    #[serde(default)]
    custom_git_build_path: Option<String>,
    #[serde(default)]
    custom_git_url: Option<String>,
    #[serde(rename = "customGitSSHKeyId", default)]
    custom_git_ssh_key_id: Option<String>,
    #[serde(default)]
    watch_paths: Option<Vec<String>>,
    #[serde(default)]
    enable_submodules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInput {
    application_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    env: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    build_args: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    build_secrets: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    preview_env: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    preview_build_args: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    preview_build_secrets: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    password: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    username: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    command: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    args: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    memory_reservation: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    memory_limit: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cpu_reservation: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cpu_limit: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    shm_size: Option<Option<String>>,
    #[serde(default)]
    clean_cache: Option<bool>,
    #[serde(default)]
    auto_deploy: Option<bool>,
    #[serde(default)]
    rollback_active: Option<bool>,
    #[serde(default)]
    replicas: Option<i32>,
    #[serde(default)]
    create_env_file: Option<bool>,
    #[serde(default)]
    is_preview_deployments_active: Option<bool>,
    #[serde(default)]
    preview_forward_auth_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    preview_wildcard: Option<Option<String>>,
    #[serde(default)]
    preview_https: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    preview_path: Option<Option<String>>,
    #[serde(default)]
    preview_port: Option<i32>,
    #[serde(default)]
    preview_limit: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    build_server_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    registry_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    build_registry_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    rollback_registry_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    docker_image: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    registry_url: Option<Option<String>>,
    #[serde(default)]
    network_ids: Option<Vec<String>>,
    #[serde(default)]
    detach_dokploy_network: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    health_check_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    restart_policy_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    placement_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    update_config_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    rollback_config_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    mode_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    labels_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    network_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    endpoint_spec_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    log_driver_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    ulimits_swarm: Option<Option<Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetHaInput {
    application_id: String,
    enabled: bool,
    #[serde(default)]
    workers_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateTraefikInput {
    application_id: String,
    traefik_config: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DropDeploymentInput {
    application_id: String,
    #[serde(default)]
    drop_build_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveInput {
    application_id: String,
    target_environment_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchInput {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    docker_image: Option<String>,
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
    application_id: String,
    #[serde(default = "default_tail")]
    tail: u32,
    #[serde(default = "default_since")]
    since: String,
    #[serde(default)]
    search: Option<String>,
}

fn default_tail() -> u32 {
    100
}

fn default_since() -> String {
    "all".to_owned()
}

// ---------------------------------------------------------------------------
// Router registration (all 36 procedures with literal string paths)
// ---------------------------------------------------------------------------

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. application.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.create", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: CreateInput = parse_input(input)?;
                if req.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("Application name is required"));
                }
                check_env_access(&s, &org_id, &perms, &req.environment_id).await?;
                require_permission(&perms, "service", "create")?;
                if let Some(ref sid) = req.server_id {
                    check_server_access(&s, &org_id, &perms, sid).await?;
                }

                let app_name = match req.app_name.filter(|v| !v.trim().is_empty()) {
                    Some(custom) => {
                        validate_safe_segment(&custom, "appName")
                            .map_err(TrpcError::bad_request)?;
                        custom
                    }
                    None => sanitize_app_name(&req.name),
                };
                let app_id = generate_id();
                let refresh_token = generate_id();
                let now_str = Utc::now().to_rfc3339();

                sqlx::query(
                    r#"
                    INSERT INTO "application" (
                        "applicationId", "name", "appName", "description",
                        "environmentId", "serverId", "refreshToken",
                        "applicationStatus", "sourceType", "buildType", "createdAt"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7,
                            'idle'::"applicationStatus", 'github'::"sourceType", 'nixpacks'::"buildType", $8)
                    "#,
                )
                .bind(&app_id)
                .bind(req.name.trim())
                .bind(&app_name)
                .bind(&req.description)
                .bind(&req.environment_id)
                .bind(&req.server_id)
                .bind(&refresh_token)
                .bind(&now_str)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                append_member_service(&s, &org_id, &session.user_id, &perms.role, &app_id).await?;
                let row = fetch_application_row(&s, &app_id).await?;
                row_to_application_json(&row, Some(&s.cipher), true, true)
            }
        });
    }

    // 2. application.deployNginxQuickstart
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.deployNginxQuickstart", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: QuickstartInput = parse_input(input)?;
                check_env_access(&s, &org_id, &perms, &req.environment_id).await?;
                require_permission(&perms, "service", "create")?;
                if let Some(ref sid) = req.server_id {
                    check_server_access(&s, &org_id, &perms, sid).await?;
                }

                let app_id = generate_id();
                let app_name = sanitize_app_name("hello-world");
                let refresh_token = generate_id();
                let now_str = Utc::now().to_rfc3339();

                sqlx::query(
                    r#"
                    INSERT INTO "application" (
                        "applicationId", "name", "appName", "description",
                        "environmentId", "serverId", "refreshToken",
                        "dockerImage", "sourceType", "applicationStatus", "createdAt"
                    )
                    VALUES ($1, 'Hello World', $2, 'Nginx demo app created by the onboarding wizard',
                            $3, $4, $5, 'nginxdemos/hello', 'docker'::"sourceType",
                            'idle'::"applicationStatus", $6)
                    "#,
                )
                .bind(&app_id)
                .bind(&app_name)
                .bind(&req.environment_id)
                .bind(&req.server_id)
                .bind(&refresh_token)
                .bind(&now_str)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                append_member_service(&s, &org_id, &session.user_id, &perms.role, &app_id).await?;

                let host = format!("{app_name}.traefik.me");
                let domain_id = generate_id();
                let _ = sqlx::query(
                    r#"
                    INSERT INTO "domain" (
                        "domainId", "host", "https", "port", "applicationId",
                        "domainType", "certificateType", "createdAt"
                    )
                    VALUES ($1, $2, false, 80, $3, 'application'::"domainType", 'none'::"certificateType", $4)
                    "#,
                )
                .bind(&domain_id)
                .bind(&host)
                .bind(&app_id)
                .bind(&now_str)
                .execute(&s.pool)
                .await;

                let app_ctx = AppCtx {
                    application_id: app_id.clone(),
                    app_name,
                    server_id: req.server_id,
                    build_server_id: None,
                    application_status: "idle".to_owned(),
                    replicas: 1,
                };
                enqueue_app_deployment(&s, &app_ctx, "Onboarding quickstart deployment", "", "deploy")
                    .await?;

                Ok(json!({
                    "applicationId": app_id,
                    "domainUrl": format!("http://{host}"),
                }))
            }
        });
    }

    // 3. application.one
    {
        let s = Arc::clone(&services);
        router.register_query("application.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "read").await?;
                let row = fetch_application_row(&s, &req.application_id).await?;
                let can_read_env = has_permission(&perms, "envVars", "read");
                let can_edit = has_permission(&perms, "service", "create");
                let can_deploy = has_permission(&perms, "deployment", "create");
                let mut val = row_to_application_json_gated(
                    &row,
                    Some(&s.cipher),
                    can_read_env,
                    can_edit,
                    can_deploy,
                )?;
                if let Some(obj) = val.as_object_mut() {
                    enrich_application_relations(&s.pool, &row, obj).await?;
                    obj.insert("hasGitProviderAccess".to_owned(), json!(true));
                    obj.insert("unauthorizedProvider".to_owned(), Value::Null);
                }
                Ok(val)
            }
        });
    }

    // 4. application.reload
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.reload", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                validate_safe_segment(&app.app_name, "appName").map_err(TrpcError::bad_request)?;
                sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                let q_name = sq(&app.app_name)?;
                let cmd = format!("docker service update --force {q_name}");
                match run_shell_on_target(&s, app.server_id.as_deref(), &cmd).await {
                    Ok(_) => {
                        sqlx::query(
                            r#"UPDATE "application" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "applicationId" = $1"#,
                        )
                        .bind(&app.application_id)
                        .execute(&s.pool)
                        .await
                        .map_err(map_db_err)?;
                        Ok(json!(true))
                    }
                    Err(e) => {
                        let _ = sqlx::query(
                            r#"UPDATE "application" SET "applicationStatus" = 'error'::"applicationStatus" WHERE "applicationId" = $1"#,
                        )
                        .bind(&app.application_id)
                        .execute(&s.pool)
                        .await;
                        Err(e)
                    }
                }
            }
        });
    }

    // 5. application.delete
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.delete", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "service",
                    "delete",
                )
                .await?;
                if app.application_status == "running" {
                    return Err(TrpcError::bad_request(
                        "The application is being deployed. Wait for it to finish or kill the build before deleting it.",
                    ));
                }

                let row = fetch_application_row(&s, &app.application_id).await?;
                let snapshot = row_to_application_json(&row, None, false, false)?;

                sqlx::query(
                    r#"DELETE FROM "preview_deployments" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                sqlx::query(r#"DELETE FROM "application" WHERE "applicationId" = $1"#)
                    .bind(&app.application_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                let app_id_clean = app.application_id.clone();
                let _ = s
                    .queue
                    .remove_waiting(|job| {
                        matches!(
                            &job.target,
                            DeploymentTarget::Application { application_id } if application_id == &app_id_clean
                        )
                    })
                    .await;

                if validate_safe_segment(&app.app_name, "appName").is_ok() {
                    let q_name = sq(&app.app_name)?;
                    if let Some(ref sid) = app.server_id {
                        let cleanup = format!(
                            "docker service rm {q_name} 2>/dev/null || true; rm -rf {DEFAULT_REMOTE_BASE}/applications/{q_name} {DEFAULT_REMOTE_BASE}/traefik/dynamic/{q_name}.yml 2>/dev/null || true"
                        );
                        let _ = run_shell_on_target(&s, Some(sid), &cleanup).await;
                    } else {
                        let _ = std::fs::remove_file(
                            s.paths.dynamic_traefik_path().join(format!("{}.yml", app.app_name)),
                        );
                        let _ = std::fs::remove_dir_all(s.paths.applications_path().join(&app.app_name));
                        let _ = run_local_cmd("docker", &["service", "rm", &app.app_name]).await;
                    }
                }

                Ok(snapshot)
            }
        });
    }

    // 6. application.stop
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.stop", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                validate_safe_segment(&app.app_name, "appName").map_err(TrpcError::bad_request)?;
                let q_name = sq(&app.app_name)?;
                let _ = run_shell_on_target(
                    &s,
                    app.server_id.as_deref(),
                    &format!("docker service scale {q_name}=0"),
                )
                .await?;
                sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_application_row(&s, &app.application_id).await?;
                row_to_application_json(&row, None, false, false)
            }
        });
    }

    // 7. application.start
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.start", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                validate_safe_segment(&app.app_name, "appName").map_err(TrpcError::bad_request)?;
                let q_name = sq(&app.app_name)?;
                let replicas = app.replicas.max(1);
                let _ = run_shell_on_target(
                    &s,
                    app.server_id.as_deref(),
                    &format!("docker service scale {q_name}={replicas}"),
                )
                .await?;
                sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_application_row(&s, &app.application_id).await?;
                row_to_application_json(&row, None, false, false)
            }
        });
    }

    // 8. application.redeploy
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.redeploy", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: DeployInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                let title = req.title.as_deref().unwrap_or("Rebuild deployment");
                let desc = req.description.as_deref().unwrap_or("");
                enqueue_app_deployment(&s, &app, title, desc, "redeploy").await?;
                Ok(json!(true))
            }
        });
    }

    // 9. application.deploy
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.deploy", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: DeployInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                let title = req.title.as_deref().unwrap_or("Manual deployment");
                let desc = req.description.as_deref().unwrap_or("");
                enqueue_app_deployment(&s, &app, title, desc, "deploy").await?;
                Ok(json!(true))
            }
        });
    }

    // 10. application.saveEnvironment
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveEnvironment", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveEnvInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "envVars", "write")
                    .await?;
                let enc_env = encrypt_opt(&s.cipher, req.env)?;
                let enc_ba = encrypt_opt(&s.cipher, req.build_args)?;
                let enc_bs = encrypt_opt(&s.cipher, req.build_secrets)?;
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "env" = $1, "buildArgs" = $2, "buildSecrets" = $3, "createEnvFile" = $4
                    WHERE "applicationId" = $5
                    "#,
                )
                .bind(enc_env)
                .bind(enc_ba)
                .bind(enc_bs)
                .bind(req.create_env_file)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 11. application.saveBuildType
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveBuildType", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveBuildTypeInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                let bt = validate_build_type(&req.build_type)?;
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "buildType" = $1::"buildType",
                        "dockerfile" = $2,
                        "publishDirectory" = $3,
                        "dockerContextPath" = $4,
                        "dockerBuildStage" = $5,
                        "herokuVersion" = $6,
                        "isStaticSpa" = $7,
                        "railpackVersion" = $8
                    WHERE "applicationId" = $9
                    "#,
                )
                .bind(bt)
                .bind(req.dockerfile)
                .bind(req.publish_directory)
                .bind(req.docker_context_path)
                .bind(req.docker_build_stage)
                .bind(req.heroku_version)
                .bind(req.is_static_spa)
                .bind(req.railpack_version)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 12. application.saveGithubProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveGithubProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveGithubInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                if let Some(ref bp) = req.build_path {
                    validate_safe_build_path(bp)?;
                }
                if let Some(ref gid) = req.github_id {
                    verify_git_provider_fk_org(&s, &org_id, "github", "githubId", gid).await?;
                }
                let trigger = match req.trigger_type.as_deref() {
                    Some(t) => validate_trigger_type(t)?,
                    None => "push",
                };
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "repository" = $1, "branch" = $2, "sourceType" = 'github'::"sourceType",
                        "owner" = $3, "buildPath" = $4, "githubId" = $5,
                        "watchPaths" = $6, "triggerType" = $7::"triggerType",
                        "triggerTags" = $8, "enableSubmodules" = $9
                    WHERE "applicationId" = $10
                    "#,
                )
                .bind(req.repository)
                .bind(req.branch)
                .bind(req.owner)
                .bind(req.build_path.unwrap_or_else(|| "/".to_owned()))
                .bind(req.github_id)
                .bind(req.watch_paths)
                .bind(trigger)
                .bind(req.trigger_tags)
                .bind(req.enable_submodules)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 13. application.saveGitlabProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveGitlabProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveGitlabInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                if let Some(ref bp) = req.gitlab_build_path {
                    validate_safe_build_path(bp)?;
                }
                if let Some(ref gid) = req.gitlab_id {
                    verify_git_provider_fk_org(&s, &org_id, "gitlab", "gitlabId", gid).await?;
                }
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "gitlabRepository" = $1, "gitlabOwner" = $2, "gitlabBranch" = $3,
                        "gitlabBuildPath" = $4, "sourceType" = 'gitlab'::"sourceType",
                        "gitlabId" = $5, "gitlabProjectId" = $6, "gitlabPathNamespace" = $7,
                        "watchPaths" = $8, "enableSubmodules" = $9
                    WHERE "applicationId" = $10
                    "#,
                )
                .bind(req.gitlab_repository)
                .bind(req.gitlab_owner)
                .bind(req.gitlab_branch)
                .bind(req.gitlab_build_path.unwrap_or_else(|| "/".to_owned()))
                .bind(req.gitlab_id)
                .bind(req.gitlab_project_id)
                .bind(req.gitlab_path_namespace)
                .bind(req.watch_paths)
                .bind(req.enable_submodules)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 14. application.saveBitbucketProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveBitbucketProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveBitbucketInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                if let Some(ref bp) = req.bitbucket_build_path {
                    validate_safe_build_path(bp)?;
                }
                if let Some(ref gid) = req.bitbucket_id {
                    verify_git_provider_fk_org(&s, &org_id, "bitbucket", "bitbucketId", gid).await?;
                }
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "bitbucketRepository" = $1, "bitbucketRepositorySlug" = $2,
                        "bitbucketOwner" = $3, "bitbucketBranch" = $4,
                        "bitbucketBuildPath" = $5, "sourceType" = 'bitbucket'::"sourceType",
                        "bitbucketId" = $6, "watchPaths" = $7, "enableSubmodules" = $8
                    WHERE "applicationId" = $9
                    "#,
                )
                .bind(req.bitbucket_repository)
                .bind(req.bitbucket_repository_slug)
                .bind(req.bitbucket_owner)
                .bind(req.bitbucket_branch)
                .bind(req.bitbucket_build_path.unwrap_or_else(|| "/".to_owned()))
                .bind(req.bitbucket_id)
                .bind(req.watch_paths)
                .bind(req.enable_submodules)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 15. application.saveGiteaProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveGiteaProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveGiteaInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                if let Some(ref bp) = req.gitea_build_path {
                    validate_safe_build_path(bp)?;
                }
                if let Some(ref gid) = req.gitea_id {
                    verify_git_provider_fk_org(&s, &org_id, "gitea", "giteaId", gid).await?;
                }
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "giteaRepository" = $1, "giteaOwner" = $2, "giteaBranch" = $3,
                        "giteaBuildPath" = $4, "sourceType" = 'gitea'::"sourceType",
                        "giteaId" = $5, "watchPaths" = $6, "enableSubmodules" = $7
                    WHERE "applicationId" = $8
                    "#,
                )
                .bind(req.gitea_repository)
                .bind(req.gitea_owner)
                .bind(req.gitea_branch)
                .bind(req.gitea_build_path.unwrap_or_else(|| "/".to_owned()))
                .bind(req.gitea_id)
                .bind(req.watch_paths)
                .bind(req.enable_submodules)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 16. application.saveAzureDevopsProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveAzureDevopsProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveAzureDevopsInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                if let Some(ref bp) = req.azure_devops_build_path {
                    validate_safe_build_path(bp)?;
                }
                if let Some(ref gid) = req.azure_devops_id {
                    verify_git_provider_fk_org(
                        &s,
                        &org_id,
                        "azure_devops",
                        "azureDevopsId",
                        gid,
                    )
                    .await?;
                }
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "azureDevopsProject" = $1, "azureDevopsRepository" = $2,
                        "azureDevopsBranch" = $3, "azureDevopsBuildPath" = $4,
                        "azureDevopsId" = $5, "enableSubmodules" = $6,
                        "sourceType" = 'azure-devops'::"sourceType"
                    WHERE "applicationId" = $7
                    "#,
                )
                .bind(req.azure_devops_project)
                .bind(req.azure_devops_repository)
                .bind(req.azure_devops_branch)
                .bind(req.azure_devops_build_path.unwrap_or_else(|| "/".to_owned()))
                .bind(req.azure_devops_id)
                .bind(req.enable_submodules)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 17. application.saveDockerProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveDockerProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveDockerInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                let enc_pw = encrypt_opt(&s.cipher, req.password)?;
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "dockerImage" = $1, "username" = $2, "password" = $3,
                        "sourceType" = 'docker'::"sourceType", "registryUrl" = $4
                    WHERE "applicationId" = $5
                    "#,
                )
                .bind(req.docker_image)
                .bind(req.username)
                .bind(enc_pw)
                .bind(req.registry_url)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 18. application.saveGitProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.saveGitProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveGitInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                if let Some(ref bp) = req.custom_git_build_path {
                    validate_safe_build_path(bp)?;
                }
                if let Some(ref key_id) = req.custom_git_ssh_key_id {
                    let key_org: Option<String> = sqlx::query_scalar(
                        r#"SELECT "organizationId" FROM "ssh-key" WHERE "sshKeyId" = $1 LIMIT 1"#,
                    )
                    .bind(key_id)
                    .fetch_optional(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                    if key_org.as_deref() != Some(org_id.as_str()) {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "You are not authorized to use this SSH key",
                        ));
                    }
                }
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "customGitBranch" = $1, "customGitBuildPath" = $2,
                        "customGitUrl" = $3, "customGitSSHKeyId" = $4,
                        "sourceType" = 'git'::"sourceType", "watchPaths" = $5,
                        "enableSubmodules" = $6
                    WHERE "applicationId" = $7
                    "#,
                )
                .bind(req.custom_git_branch)
                .bind(req.custom_git_build_path)
                .bind(req.custom_git_url)
                .bind(req.custom_git_ssh_key_id)
                .bind(req.watch_paths)
                .bind(req.enable_submodules)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 19. application.disconnectGitProvider
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.disconnectGitProvider", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "repository" = NULL, "branch" = NULL, "owner" = NULL,
                        "buildPath" = '/', "githubId" = NULL,
                        "triggerType" = 'push'::"triggerType", "triggerTags" = NULL,
                        "gitlabRepository" = NULL, "gitlabOwner" = NULL, "gitlabBranch" = NULL,
                        "gitlabBuildPath" = NULL, "gitlabId" = NULL, "gitlabProjectId" = NULL,
                        "gitlabPathNamespace" = NULL,
                        "bitbucketRepository" = NULL, "bitbucketOwner" = NULL,
                        "bitbucketBranch" = NULL, "bitbucketBuildPath" = NULL, "bitbucketId" = NULL,
                        "giteaRepository" = NULL, "giteaOwner" = NULL, "giteaBranch" = NULL,
                        "giteaBuildPath" = NULL, "giteaId" = NULL,
                        "azureDevopsProject" = NULL, "azureDevopsRepository" = NULL,
                        "azureDevopsBranch" = NULL, "azureDevopsBuildPath" = NULL, "azureDevopsId" = NULL,
                        "customGitBranch" = NULL, "customGitBuildPath" = NULL,
                        "customGitUrl" = NULL, "customGitSSHKeyId" = NULL,
                        "sourceType" = 'github'::"sourceType", "watchPaths" = NULL,
                        "enableSubmodules" = false
                    WHERE "applicationId" = $1
                    "#,
                )
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 20. application.markRunning
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.markRunning", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'running'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 21. application.update
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.update", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: UpdateInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;

                if req.preview_forward_auth_enabled == Some(true) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Forward auth is not available in OSS edition",
                    ));
                }
                if let Some(Some(ref bsid)) = req.build_server_id {
                    check_server_access(&s, &org_id, &perms, bsid).await?;
                }
                if let Some(Some(ref rid)) = req.registry_id {
                    verify_registry_org(&s, &org_id, rid).await?;
                }
                if let Some(Some(ref brid)) = req.build_registry_id {
                    verify_registry_org(&s, &org_id, brid).await?;
                }
                if let Some(Some(ref rrid)) = req.rollback_registry_id {
                    verify_registry_org(&s, &org_id, rrid).await?;
                }

                let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(r#"UPDATE "application" SET "#);
                let mut sep = qb.separated(", ");
                let mut has_fields = false;

                macro_rules! set_opt {
                    ($col:literal, $val:expr) => {
                        if let Some(v) = $val {
                            sep.push(concat!($col, " = "));
                            sep.push_bind_unseparated(v);
                            has_fields = true;
                        }
                    };
                }
                macro_rules! set_enc_double {
                    ($col:literal, $val:expr) => {
                        if let Some(v) = $val {
                            let enc = encrypt_opt(&s.cipher, v)?;
                            sep.push(concat!($col, " = "));
                            sep.push_bind_unseparated(enc);
                            has_fields = true;
                        }
                    };
                }

                set_opt!(r#""name""#, req.name);
                set_opt!(r#""description""#, req.description);
                set_enc_double!(r#""env""#, req.env);
                set_enc_double!(r#""buildArgs""#, req.build_args);
                set_enc_double!(r#""buildSecrets""#, req.build_secrets);
                set_enc_double!(r#""previewEnv""#, req.preview_env);
                set_enc_double!(r#""previewBuildArgs""#, req.preview_build_args);
                set_enc_double!(r#""previewBuildSecrets""#, req.preview_build_secrets);
                set_enc_double!(r#""password""#, req.password);
                set_opt!(r#""username""#, req.username);
                set_opt!(r#""command""#, req.command);
                set_opt!(r#""args""#, req.args);
                set_opt!(r#""memoryReservation""#, req.memory_reservation);
                set_opt!(r#""memoryLimit""#, req.memory_limit);
                set_opt!(r#""cpuReservation""#, req.cpu_reservation);
                set_opt!(r#""cpuLimit""#, req.cpu_limit);
                set_opt!(r#""shmSize""#, req.shm_size);
                set_opt!(r#""cleanCache""#, req.clean_cache);
                set_opt!(r#""autoDeploy""#, req.auto_deploy);
                set_opt!(r#""rollbackActive""#, req.rollback_active);
                set_opt!(r#""replicas""#, req.replicas);
                set_opt!(r#""createEnvFile""#, req.create_env_file);
                set_opt!(r#""isPreviewDeploymentsActive""#, req.is_preview_deployments_active);
                set_opt!(r#""previewWildcard""#, req.preview_wildcard);
                set_opt!(r#""previewHttps""#, req.preview_https);
                set_opt!(r#""previewPath""#, req.preview_path);
                set_opt!(r#""previewPort""#, req.preview_port);
                set_opt!(r#""previewLimit""#, req.preview_limit);
                set_opt!(r#""buildServerId""#, req.build_server_id);
                set_opt!(r#""registryId""#, req.registry_id);
                set_opt!(r#""buildRegistryId""#, req.build_registry_id);
                set_opt!(r#""rollbackRegistryId""#, req.rollback_registry_id);
                set_opt!(r#""dockerImage""#, req.docker_image);
                set_opt!(r#""registryUrl""#, req.registry_url);
                set_opt!(r#""networkIds""#, req.network_ids);
                set_opt!(r#""detachDokployNetwork""#, req.detach_dokploy_network);
                set_opt!(r#""healthCheckSwarm""#, req.health_check_swarm);
                set_opt!(r#""restartPolicySwarm""#, req.restart_policy_swarm);
                set_opt!(r#""placementSwarm""#, req.placement_swarm);
                set_opt!(r#""updateConfigSwarm""#, req.update_config_swarm);
                set_opt!(r#""rollbackConfigSwarm""#, req.rollback_config_swarm);
                set_opt!(r#""modeSwarm""#, req.mode_swarm);
                set_opt!(r#""labelsSwarm""#, req.labels_swarm);
                set_opt!(r#""networkSwarm""#, req.network_swarm);
                set_opt!(r#""endpointSpecSwarm""#, req.endpoint_spec_swarm);
                set_opt!(r#""logDriverSwarm""#, req.log_driver_swarm);
                set_opt!(r#""ulimitsSwarm""#, req.ulimits_swarm);

                if !has_fields {
                    return Ok(json!(true));
                }

                qb.push(r#" WHERE "applicationId" = "#);
                qb.push_bind(&req.application_id);
                qb.build().execute(&s.pool).await.map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 22. application.refreshToken
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.refreshToken", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                let new_token = generate_id();
                sqlx::query(
                    r#"UPDATE "application" SET "refreshToken" = $1 WHERE "applicationId" = $2"#,
                )
                .bind(&new_token)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 23. application.cleanQueues
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.cleanQueues", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "cancel",
                )
                .await?;
                let target_id = req.application_id;
                s.queue
                    .remove_waiting(|job| {
                        matches!(
                            &job.target,
                            DeploymentTarget::Application { application_id } if application_id == &target_id
                        )
                    })
                    .await;
                Ok(json!(true))
            }
        });
    }

    // 24. application.clearDeployments
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.clearDeployments", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                sqlx::query(
                    r#"
                    DELETE FROM "deployment"
                    WHERE "applicationId" = $1
                      AND "status" <> 'running'::"deploymentStatus"
                    "#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                if app.server_id.is_none() && validate_safe_segment(&app.app_name, "appName").is_ok() {
                    let _ = std::fs::remove_dir_all(s.paths.logs_path().join(&app.app_name));
                }
                Ok(json!(true))
            }
        });
    }

    // 25. application.killBuild
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.killBuild", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "cancel",
                )
                .await?;
                let app_id_clean = app.application_id.clone();
                s.queue
                    .remove_waiting(|job| {
                        matches!(
                            &job.target,
                            DeploymentTarget::Application { application_id } if application_id == &app_id_clean
                        )
                    })
                    .await;
                sqlx::query(
                    r#"
                    UPDATE "deployment"
                    SET "status" = 'cancelled'::"deploymentStatus", "finishedAt" = $1
                    WHERE "applicationId" = $2 AND "status" = 'running'::"deploymentStatus"
                    "#,
                )
                .bind(Utc::now().to_rfc3339())
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 26. application.highAvailabilityStatus
    {
        let s = Arc::clone(&services);
        router.register_query("application.highAvailabilityStatus", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "service",
                    "read",
                )
                .await?;
                Ok(json!({
                    "applicationId": app.application_id,
                    "enabled": app.replicas >= 2,
                    "replicas": app.replicas,
                    "readyReplicas": 0,
                    "workersOnly": false,
                    "canEnable": false,
                    "checks": [],
                }))
            }
        });
    }

    // 27. application.highAvailabilityReplicas
    {
        let s = Arc::clone(&services);
        router.register_query("application.highAvailabilityReplicas", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "service",
                    "read",
                )
                .await?;
                Ok(json!({
                    "applicationId": app.application_id,
                    "desiredReplicas": app.replicas,
                    "replicas": [],
                    "tasks": [],
                    "health": {
                        "running": 0,
                        "total": app.replicas,
                        "healthy": false,
                    },
                }))
            }
        });
    }

    // 28. application.setHighAvailability
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.setHighAvailability", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SetHaInput = parse_input(input)?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                let replicas = if req.enabled { 2 } else { 1 };
                let placement = if req.enabled && req.workers_only {
                    Some(json!({ "Constraints": ["node.role == worker"] }))
                } else {
                    None
                };
                sqlx::query(
                    r#"UPDATE "application" SET "replicas" = $1, "placementSwarm" = $2 WHERE "applicationId" = $3"#,
                )
                .bind(replicas)
                .bind(placement)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 29. application.rebalanceHighAvailability
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.rebalanceHighAvailability", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                validate_safe_segment(&app.app_name, "appName").map_err(TrpcError::bad_request)?;
                let q_name = sq(&app.app_name)?;
                let _ = run_shell_on_target(
                    &s,
                    app.server_id.as_deref(),
                    &format!("docker service update --force {q_name}"),
                )
                .await?;
                Ok(json!(true))
            }
        });
    }

    // 30. application.readTraefikConfig
    {
        let s = Arc::clone(&services);
        router.register_query("application.readTraefikConfig", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "traefikFiles",
                    "read",
                )
                .await?;
                if let Some(ref sid) = app.server_id {
                    validate_safe_segment(&app.app_name, "appName")
                        .map_err(TrpcError::bad_request)?;
                    let remote_path = format!(
                        "{DEFAULT_REMOTE_BASE}/traefik/dynamic/{}.yml",
                        app.app_name
                    );
                    let cmd = format!("cat {}", sq(&remote_path)?);
                    let content = run_shell_on_target(&s, Some(sid), &cmd)
                        .await
                        .ok();
                    Ok(json!(content))
                } else {
                    let path = traefik_config_path(&s, &app.app_name)?;
                    let content = std::fs::read_to_string(&path).ok();
                    Ok(json!(content))
                }
            }
        });
    }

    // 31. application.updateTraefikConfig
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.updateTraefikConfig", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: UpdateTraefikInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "traefikFiles",
                    "write",
                )
                .await?;
                if let Some(ref sid) = app.server_id {
                    validate_safe_segment(&app.app_name, "appName")
                        .map_err(TrpcError::bad_request)?;
                    let target = load_ssh_target(&s, sid).await?;
                    let remote_dir = format!("{DEFAULT_REMOTE_BASE}/traefik/dynamic");
                    let remote_file = format!("{remote_dir}/{}.yml", app.app_name);
                    let cmd = format!(
                        "mkdir -p {} && cat > {}",
                        sq(&remote_dir)?,
                        sq(&remote_file)?
                    );
                    let out = s
                        .ssh
                        .exec_with_stdin(&target, &cmd, req.traefik_config.as_bytes())
                        .await
                        .map_err(|e| {
                            TrpcError::new(TrpcErrorCode::InternalServerError, e.to_string())
                        })?;
                    if out.exit_code != 0 {
                        return Err(TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to write remote Traefik config",
                        ));
                    }
                } else {
                    let path = traefik_config_path(&s, &app.app_name)?;
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent).map_err(|_| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                "Failed to create Traefik config directory",
                            )
                        })?;
                    }
                    std::fs::write(&path, req.traefik_config.as_bytes()).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to write Traefik config",
                        )
                    })?;
                }
                Ok(json!(true))
            }
        });
    }

    // 32. application.dropDeployment
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.dropDeployment", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: DropDeploymentInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "create",
                )
                .await?;
                if let Some(ref bp) = req.drop_build_path {
                    validate_safe_build_path(bp)?;
                }
                sqlx::query(
                    r#"
                    UPDATE "application"
                    SET "sourceType" = 'drop'::"sourceType", "dropBuildPath" = $1
                    WHERE "applicationId" = $2
                    "#,
                )
                .bind(req.drop_build_path.unwrap_or_default())
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                enqueue_app_deployment(&s, &app, "Manual deployment", "", "deploy").await?;
                Ok(json!(true))
            }
        });
    }

    // 33. application.move
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.move", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: MoveInput = parse_input(input)?;
                check_env_access(&s, &org_id, &perms, &req.target_environment_id).await?;
                load_app_access(&s, &org_id, &perms, &req.application_id, "service", "create")
                    .await?;
                sqlx::query(
                    r#"UPDATE "application" SET "environmentId" = $1 WHERE "applicationId" = $2"#,
                )
                .bind(&req.target_environment_id)
                .bind(&req.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_application_row(&s, &req.application_id).await?;
                row_to_application_json(&row, None, false, false)
            }
        });
    }

    // 34. application.cancelDeployment
    {
        let s = Arc::clone(&services);
        router.register_mutation("application.cancelDeployment", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: AppIdInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "deployment",
                    "cancel",
                )
                .await?;
                let target_id = app.application_id.clone();
                s.queue
                    .remove_waiting(|job| {
                        matches!(
                            &job.target,
                            DeploymentTarget::Application { application_id } if application_id == &target_id
                        )
                    })
                    .await;
                sqlx::query(
                    r#"
                    UPDATE "deployment"
                    SET "status" = 'cancelled'::"deploymentStatus", "finishedAt" = $1
                    WHERE "applicationId" = $2 AND "status" = 'running'::"deploymentStatus"
                    "#,
                )
                .bind(Utc::now().to_rfc3339())
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                sqlx::query(
                    r#"UPDATE "application" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!({
                    "success": true,
                    "message": "Deployment cancellation requested",
                }))
            }
        });
    }

    // 35. application.search
    {
        let s = Arc::clone(&services);
        router.register_query("application.search", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "service", "read")?;
                let req: SearchInput = parse_input(input)?;
                let limit = req.limit.clamp(1, 100);
                let offset = req.offset.max(0);

                if perms.role != "owner" && perms.role != "admin" && perms.accessed_services.is_empty() {
                    return Ok(json!({ "items": [], "total": 0 }));
                }

                let push_filters = |qb: &mut QueryBuilder<Postgres>| {
                    qb.push(r#" WHERE p."organizationId" = "#);
                    qb.push_bind(org_id.clone());

                    if let Some(ref pid) = req.project_id {
                        qb.push(r#" AND e."projectId" = "#);
                        qb.push_bind(pid.clone());
                    }
                    if let Some(ref eid) = req.environment_id {
                        qb.push(r#" AND a."environmentId" = "#);
                        qb.push_bind(eid.clone());
                    }
                    if perms.role != "owner" && perms.role != "admin" {
                        qb.push(r#" AND a."applicationId" = ANY("#);
                        qb.push_bind(perms.accessed_services.clone());
                        qb.push(")");
                    }
                    if let Some(ref raw_q) = req.q {
                        let trimmed = raw_q.trim();
                        if !trimmed.is_empty() {
                            let pat = format!("%{}%", escape_like(trimmed));
                            qb.push(r#" AND (a."name" ILIKE "#);
                            qb.push_bind(pat.clone());
                            qb.push(r#" ESCAPE '\' OR a."appName" ILIKE "#);
                            qb.push_bind(pat.clone());
                            qb.push(r#" ESCAPE '\' OR COALESCE(a."description", '') ILIKE "#);
                            qb.push_bind(pat.clone());
                            qb.push(r#" ESCAPE '\' OR COALESCE(a."repository", '') ILIKE "#);
                            qb.push_bind(pat.clone());
                            qb.push(r#" ESCAPE '\' OR COALESCE(a."owner", '') ILIKE "#);
                            qb.push_bind(pat.clone());
                            qb.push(r#" ESCAPE '\' OR COALESCE(a."dockerImage", '') ILIKE "#);
                            qb.push_bind(pat);
                            qb.push(r#" ESCAPE '\')"#);
                        }
                    }
                    macro_rules! push_like {
                        ($col:literal, $field:expr) => {
                            if let Some(ref raw) = $field {
                                let trimmed = raw.trim();
                                if !trimmed.is_empty() {
                                    let pat = format!("%{}%", escape_like(trimmed));
                                    qb.push(concat!(" AND COALESCE(", $col, ", '') ILIKE "));
                                    qb.push_bind(pat);
                                    qb.push(r#" ESCAPE '\'"#);
                                }
                            }
                        };
                    }
                    push_like!(r#"a."name""#, req.name);
                    push_like!(r#"a."appName""#, req.app_name);
                    push_like!(r#"a."description""#, req.description);
                    push_like!(r#"a."repository""#, req.repository);
                    push_like!(r#"a."owner""#, req.owner);
                    push_like!(r#"a."dockerImage""#, req.docker_image);
                };

                let mut items_qb: QueryBuilder<Postgres> = QueryBuilder::new(
                    r#"
                    SELECT a."applicationId", a."name", a."appName", a."description",
                           a."environmentId", a."applicationStatus"::text AS "applicationStatus",
                           a."sourceType"::text AS "sourceType", a."createdAt"
                    FROM "application" a
                    INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    "#,
                );
                push_filters(&mut items_qb);
                items_qb.push(r#" ORDER BY a."createdAt" DESC LIMIT "#);
                items_qb.push_bind(limit);
                items_qb.push(" OFFSET ");
                items_qb.push_bind(offset);

                let rows = items_qb
                    .build()
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                let mut count_qb: QueryBuilder<Postgres> = QueryBuilder::new(
                    r#"
                    SELECT COUNT(*)::bigint
                    FROM "application" a
                    INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    "#,
                );
                push_filters(&mut count_qb);
                let total: i64 = count_qb
                    .build_query_scalar()
                    .fetch_one(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                let items: Vec<Value> = rows
                    .into_iter()
                    .map(|row| {
                        json!({
                            "applicationId": row.get::<String, _>("applicationId"),
                            "name": row.get::<String, _>("name"),
                            "appName": row.get::<String, _>("appName"),
                            "description": row.get::<Option<String>, _>("description"),
                            "environmentId": row.get::<String, _>("environmentId"),
                            "applicationStatus": row.get::<String, _>("applicationStatus"),
                            "sourceType": row.get::<String, _>("sourceType"),
                            "createdAt": row.get::<String, _>("createdAt"),
                        })
                    })
                    .collect();

                Ok(json!({ "items": items, "total": total }))
            }
        });
    }

    // 36. application.readLogs
    {
        let s = Arc::clone(&services);
        router.register_query("application.readLogs", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: ReadLogsInput = parse_input(input)?;
                let app = load_app_access(
                    &s,
                    &org_id,
                    &perms,
                    &req.application_id,
                    "service",
                    "read",
                )
                .await?;
                let tail = req.tail.clamp(1, 10_000);
                validate_since(&req.since)?;
                if let Some(ref q) = req.search {
                    validate_log_search(q)?;
                }
                validate_safe_segment(&app.app_name, "appName").map_err(TrpcError::bad_request)?;

                let q_name = sq(&app.app_name)?;
                let mut cmd = format!("docker service logs --tail {tail} --timestamps");
                if req.since != "all" {
                    cmd.push_str(&format!(" --since {}", sq(&req.since)?));
                }
                cmd.push_str(&format!(" {q_name} 2>&1"));
                if let Some(ref q) = req.search {
                    if !q.is_empty() {
                        cmd.push_str(&format!(" | grep -F -i -- {}", sq(q)?));
                    }
                }
                let logs = run_shell_on_target(&s, app.server_id.as_deref(), &cmd)
                    .await
                    .unwrap_or_default();
                Ok(json!(logs))
            }
        });
    }
}

async fn enrich_application_relations(
    pool: &sqlx::PgPool,
    row: &PgRow,
    obj: &mut serde_json::Map<String, Value>,
) -> Result<(), TrpcError> {
    let app_id: String = row.get("applicationId");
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

    let (domains, deployments, mounts, redirects, security, ports, previews) = tokio::try_join!(
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(d)), '[]'::json) FROM "domain" d WHERE d."applicationId" = $1"#,
            app_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(dp) ORDER BY dp."createdAt" DESC), '[]'::json) FROM "deployment" dp WHERE dp."applicationId" = $1"#,
            app_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(m)), '[]'::json) FROM "mount" m WHERE m."applicationId" = $1"#,
            app_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(r)), '[]'::json) FROM "redirect" r WHERE r."applicationId" = $1"#,
            app_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(sec)), '[]'::json) FROM "security" sec WHERE sec."applicationId" = $1"#,
            app_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(p)), '[]'::json) FROM "port" p WHERE p."applicationId" = $1"#,
            app_id.clone(),
        ),
        list_json(
            r#"SELECT COALESCE(json_agg(to_jsonb(pv) ORDER BY pv."createdAt" DESC), '[]'::json) FROM "preview_deployments" pv WHERE pv."applicationId" = $1"#,
            app_id,
        ),
    )?;

    obj.insert("domains".to_owned(), domains);
    obj.insert("deployments".to_owned(), deployments);
    obj.insert("mounts".to_owned(), mounts);
    obj.insert("redirects".to_owned(), redirects);
    obj.insert("security".to_owned(), security);
    obj.insert("ports".to_owned(), ports);
    obj.insert("previewDeployments".to_owned(), previews);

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
        ("registry", "registryId", "registry", "registryId", "- 'password'"),
        (
            "buildRegistry",
            "buildRegistryId",
            "registry",
            "registryId",
            "- 'password'",
        ),
        (
            "rollbackRegistry",
            "rollbackRegistryId",
            "registry",
            "registryId",
            "- 'password'",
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
