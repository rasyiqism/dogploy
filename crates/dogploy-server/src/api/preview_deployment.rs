//! Port of upstream `previewDeployment` tRPC router (6 procedures).
//!
//! Security invariants:
//! - Every ID-bearing procedure (`all`, `one`, `create`, `delete`, `deploy`,
//!   `redeploy`) derives `org_id` from `require_org_ctx` and returns `NOT_FOUND`
//!   when the application or preview deployment does not exist or belongs to a
//!   different organization (preventing cross-org IDOR and enumeration).
//! - Member RBAC enforces `can_access_project`, `can_access_environment`, and
//!   `accessed_services` allowlist, plus:
//!   - `all`, `one`: `deployment:read` (and `service:read`)
//!   - `create`: `deployment:create` and `service:create`
//!   - `delete`: `deployment:cancel` and `service:create`
//!   - `deploy`, `redeploy`: `deployment:create`
//! - `branch`, `tag` (`imageTag`), `pullRequestId`, `pullRequestNumber`,
//!   `pullRequestTitle`, `pullRequestURL`, and generated `domain` host are
//!   strictly validated (no control chars, no shell metacharacters, no path
//!   traversal, valid `http`/`https` URL scheme if `pullRequestURL` provided).
//! - `forwardAuthEnabled` is always forced `false` (no proprietary forward-auth).
//! - No DB transaction is held across Docker/SSH/filesystem/queue operations.
//! - `deploy` and `redeploy` enqueue non-blocking onto `services.queue`.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::MemberPermissions;
use dogploy_queue::{DeploymentJob, DeploymentTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use rand::Rng as _;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    generate_id, map_db_err, parse_input, require_org_ctx, require_permission, AppServices,
};
use crate::api::deployment::check_member_service_allowlist;
use crate::deployer::{resolve_log_file_path, validate_safe_segment};

const MAX_BRANCH_LEN: usize = 255;
const MAX_IMAGE_TAG_LEN: usize = 128;
const MAX_PR_ID_LEN: usize = 128;
const MAX_PR_NUMBER_LEN: usize = 16;
const MAX_PR_TITLE_LEN: usize = 512;
const MAX_PR_URL_LEN: usize = 2048;
const MAX_LOG_TITLE_LEN: usize = 256;
const MAX_LOG_DESC_LEN: usize = 1024;
const DEFAULT_PREVIEW_LIMIT: i32 = 3;
const DEFAULT_PREVIEW_PATH: &str = "/";
const DEFAULT_PREVIEW_PORT: i32 = 3000;

const DOMAIN_COLS: &str = r#"
    d."domainId" AS "dom_domainId",
    d."host" AS "dom_host",
    d."https" AS "dom_https",
    d."port" AS "dom_port",
    d."customEntrypoint" AS "dom_customEntrypoint",
    d."path" AS "dom_path",
    d."serviceName" AS "dom_serviceName",
    d."domainType"::text AS "dom_domainType",
    d."uniqueConfigKey" AS "dom_uniqueConfigKey",
    d."createdAt" AS "dom_createdAt",
    d."composeId" AS "dom_composeId",
    d."customCertResolver" AS "dom_customCertResolver",
    d."applicationId" AS "dom_applicationId",
    d."previewDeploymentId" AS "dom_previewDeploymentId",
    d."certificateType"::text AS "dom_certificateType",
    d."internalPath" AS "dom_internalPath",
    d."stripPath" AS "dom_stripPath",
    d."middlewares" AS "dom_middlewares",
    d."forwardAuthEnabled" AS "dom_forwardAuthEnabled",
    d."enabled" AS "dom_enabled"
"#;

// ---------------------------------------------------------------------------
// Input structs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatePreviewInput {
    application_id: String,
    branch: Option<String>,
    tag: Option<String>,
    pull_request_id: Option<String>,
    pull_request_number: Option<String>,
    #[serde(rename = "pullRequestURL")]
    pull_request_url: Option<String>,
    pull_request_title: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationIdInput {
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewIdInput {
    preview_deployment_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedeployPreviewInput {
    preview_deployment_id: String,
    title: Option<String>,
    description: Option<String>,
}

// ---------------------------------------------------------------------------
// Internal DB context structs
// ---------------------------------------------------------------------------

struct ApplicationCtx {
    application_id: String,
    app_name: String,
    source_type: String,
    server_id: Option<String>,
    build_server_id: Option<String>,
    server_ip: Option<String>,
    preview_wildcard: Option<String>,
    preview_path: String,
    preview_port: i32,
    preview_https: bool,
    certificate_type: String,
    preview_custom_cert_resolver: Option<String>,
    preview_limit: i32,
}

struct PreviewCtx {
    preview_deployment_id: String,
    application_id: String,
    app_name: String,
    branch: Option<String>,
    image_tag: Option<String>,
    domain_id: Option<String>,
    server_id: Option<String>,
    build_server_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validate_non_empty_id(raw: &str, field: &str) -> Result<String, TrpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TrpcError::bad_request(format!("Invalid {field}")));
    }
    Ok(trimmed.to_owned())
}

fn has_control_or_shell_meta(s: &str) -> bool {
    s.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(
                b,
                b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')' | b'\\' | b'"' | b'\''
            )
    })
}

fn validate_branch(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty()
        || raw.len() > MAX_BRANCH_LEN
        || raw.starts_with('-')
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains("..")
        || raw.contains("@{")
        || raw.contains("//")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'#'))
    {
        return Err(TrpcError::bad_request("Invalid branch name"));
    }
    Ok(raw.to_owned())
}

fn validate_image_tag(raw: &str) -> Result<String, TrpcError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IMAGE_TAG_LEN {
        return Err(TrpcError::bad_request("Invalid image tag"));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return Err(TrpcError::bad_request("Invalid image tag"));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(TrpcError::bad_request("Invalid image tag"));
    }
    Ok(raw.to_owned())
}

fn validate_pull_request_id(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty()
        || raw.len() > MAX_PR_ID_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TrpcError::bad_request("Invalid pullRequestId"));
    }
    Ok(raw.to_owned())
}

fn validate_pull_request_number(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() || raw.len() > MAX_PR_NUMBER_LEN || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TrpcError::bad_request("Invalid pullRequestNumber"));
    }
    Ok(raw.to_owned())
}

fn validate_pull_request_title(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() || raw.len() > MAX_PR_TITLE_LEN || has_control_or_shell_meta(raw) {
        return Err(TrpcError::bad_request("Invalid pullRequestTitle"));
    }
    Ok(raw.to_owned())
}

fn validate_pull_request_url(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty()
        || raw.len() > MAX_PR_URL_LEN
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw
            .bytes()
            .any(|b| matches!(b, b'`' | b'$' | b';' | b'|' | b'<' | b'>' | b'\\' | b'"' | b'\''))
    {
        return Err(TrpcError::bad_request("Invalid pullRequestURL"));
    }
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        r
    } else if let Some(r) = raw.strip_prefix("http://") {
        r
    } else {
        return Err(TrpcError::bad_request(
            "Invalid pullRequestURL: scheme must be http or https",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.split('@').next_back().unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    if host.is_empty() || !host.contains('.') && host != "localhost" {
        return Err(TrpcError::bad_request(
            "Invalid pullRequestURL: missing or invalid host",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_domain_host(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.starts_with('-')
        || raw.ends_with('-')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(TrpcError::bad_request(
            "Invalid domain host: only alphanumeric characters, dots, and hyphens are allowed",
        ));
    }
    for label in raw.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(TrpcError::bad_request("Invalid domain host label"));
        }
    }
    Ok(raw.to_owned())
}

fn validate_log_text(raw: &str, max_len: usize, field: &str) -> Result<String, TrpcError> {
    if raw.len() > max_len || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TrpcError::bad_request(format!("Invalid {field}")));
    }
    Ok(raw.to_owned())
}

fn validate_preview_source(
    source_type: &str,
    branch: Option<&str>,
    image_tag: Option<&str>,
) -> Result<(), TrpcError> {
    if source_type == "drop" {
        return Err(TrpcError::bad_request(
            "Previews need a Git repository or a Docker image",
        ));
    }
    if source_type == "docker" {
        if image_tag.is_none() || branch.is_some() {
            return Err(TrpcError::bad_request(
                "This application uses a Docker image, its previews need a tag instead of a branch",
            ));
        }
    } else if branch.is_none() || image_tag.is_some() {
        return Err(TrpcError::bad_request(
            "This application uses a Git repository, its previews need a branch instead of a tag",
        ));
    }
    Ok(())
}

fn generate_short_suffix(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn build_preview_app_name(base_app_name: &str) -> String {
    let sanitized: String = base_app_name
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    let prefix = if trimmed.is_empty() { "app" } else { trimmed };
    format!("preview-{prefix}-{}", generate_short_suffix(6))
}

async fn generate_wildcard_domain(
    services: &AppServices,
    base_domain: &str,
    app_name: &str,
    server_ip: Option<&str>,
) -> Result<String, TrpcError> {
    if !base_domain.starts_with("*.") {
        return Err(TrpcError::bad_request(
            r#"The preview wildcard domain must start with "*.""#,
        ));
    }
    let candidate = if base_domain.contains("sslip.io") {
        let mut ip = server_ip.unwrap_or("").trim().to_owned();
        if ip.is_empty() {
            let db_ip: Option<Option<String>> = sqlx::query_scalar(
                r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
            )
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?;
            ip = db_ip.flatten().unwrap_or_default().trim().to_owned();
        }
        let slug_ip = ip.replace(['.', ':'], "-");
        let label = if slug_ip.is_empty() {
            app_name.to_owned()
        } else {
            format!("{app_name}-{slug_ip}")
        };
        base_domain.replacen('*', &label, 1)
    } else {
        base_domain.replacen('*', app_name, 1)
    };
    validate_domain_host(&candidate)
}

fn format_domain_url(https: bool, host: &str) -> String {
    format!("{}://{host}", if https { "https" } else { "http" })
}

// ---------------------------------------------------------------------------
// Authorization & lookup helpers (cross-org always returns NOT_FOUND)
// ---------------------------------------------------------------------------

async fn load_and_authorize_application(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    application_id: &str,
    check_service_create: bool,
    deployment_action: &str,
) -> Result<ApplicationCtx, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            a."applicationId",
            a."appName",
            a."sourceType"::text AS "sourceType",
            a."serverId",
            a."buildServerId",
            s."ipAddress" AS "serverIp",
            a."previewWildcard",
            a."previewPath",
            a."previewPort",
            a."previewHttps",
            a."certificateType"::text AS "certificateType",
            a."previewCustomCertResolver",
            a."previewLimit",
            e."environmentId",
            p."projectId",
            p."organizationId"
        FROM "application" a
        INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        LEFT JOIN "server" s ON s."serverId" = a."serverId"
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

    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Application not found",
        ));
    }

    if check_service_create {
        require_permission(perms, "service", "create")?;
    } else {
        require_permission(perms, "service", "read")?;
    }
    require_permission(perms, "deployment", deployment_action)?;

    let project_id: String = row.get("projectId");
    let env_id: String = row.get("environmentId");
    check_member_service_allowlist(perms, &project_id, &env_id, application_id)?;

    Ok(ApplicationCtx {
        application_id: row.get("applicationId"),
        app_name: row.get("appName"),
        source_type: row.get("sourceType"),
        server_id: row.get("serverId"),
        build_server_id: row.get("buildServerId"),
        server_ip: row.get("serverIp"),
        preview_wildcard: row.get("previewWildcard"),
        preview_path: row
            .get::<Option<String>, _>("previewPath")
            .unwrap_or_else(|| DEFAULT_PREVIEW_PATH.to_owned()),
        preview_port: row
            .get::<Option<i32>, _>("previewPort")
            .unwrap_or(DEFAULT_PREVIEW_PORT),
        preview_https: row.get("previewHttps"),
        certificate_type: row.get("certificateType"),
        preview_custom_cert_resolver: row.get("previewCustomCertResolver"),
        preview_limit: row
            .get::<Option<i32>, _>("previewLimit")
            .unwrap_or(DEFAULT_PREVIEW_LIMIT),
    })
}

async fn load_and_authorize_preview(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    preview_deployment_id: &str,
    check_service_create: bool,
    deployment_action: &str,
) -> Result<(PreviewCtx, PgRow), TrpcError> {
    let sql = format!(
        r#"
        SELECT
            pd."previewDeploymentId",
            pd."branch",
            pd."imageTag",
            pd."pullRequestId",
            pd."pullRequestNumber",
            pd."pullRequestURL",
            pd."pullRequestTitle",
            pd."pullRequestCommentId",
            pd."previewStatus"::text AS "previewStatus",
            pd."appName",
            pd."applicationId",
            pd."domainId",
            pd."createdAt",
            a."serverId" AS "app_serverId",
            a."buildServerId" AS "app_buildServerId",
            e."environmentId",
            p."projectId",
            p."organizationId",
            {DOMAIN_COLS}
        FROM "preview_deployments" pd
        INNER JOIN "application" a ON a."applicationId" = pd."applicationId"
        INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        LEFT JOIN "domain" d ON d."domainId" = pd."domainId"
        WHERE pd."previewDeploymentId" = $1
        LIMIT 1
        "#
    );

    let row = sqlx::query(&sql)
        .bind(preview_deployment_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Preview Deployment not found",
        ));
    };

    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Preview Deployment not found",
        ));
    }

    if check_service_create {
        require_permission(perms, "service", "create")?;
    } else {
        require_permission(perms, "service", "read")?;
    }
    require_permission(perms, "deployment", deployment_action)?;

    let application_id: String = row.get("applicationId");
    let project_id: String = row.get("projectId");
    let env_id: String = row.get("environmentId");
    check_member_service_allowlist(perms, &project_id, &env_id, &application_id)?;

    let ctx = PreviewCtx {
        preview_deployment_id: row.get("previewDeploymentId"),
        application_id,
        app_name: row.get("appName"),
        branch: row.get("branch"),
        image_tag: row.get("imageTag"),
        domain_id: row.get("domainId"),
        server_id: row.get("app_serverId"),
        build_server_id: row.get("app_buildServerId"),
    };

    Ok((ctx, row))
}

// ---------------------------------------------------------------------------
// JSON serialization helpers
// ---------------------------------------------------------------------------

fn domain_from_joined_row(row: &PgRow) -> Value {
    let domain_id: Option<String> = row.try_get("dom_domainId").ok().flatten();
    let Some(domain_id) = domain_id else {
        return Value::Null;
    };
    json!({
        "domainId": domain_id,
        "host": row.get::<String, _>("dom_host"),
        "https": row.get::<bool, _>("dom_https"),
        "port": row.get::<Option<i32>, _>("dom_port"),
        "customEntrypoint": row.get::<Option<String>, _>("dom_customEntrypoint"),
        "path": row.get::<Option<String>, _>("dom_path"),
        "serviceName": row.get::<Option<String>, _>("dom_serviceName"),
        "domainType": row.get::<Option<String>, _>("dom_domainType"),
        "uniqueConfigKey": row.get::<i32, _>("dom_uniqueConfigKey"),
        "createdAt": row.get::<String, _>("dom_createdAt"),
        "composeId": row.get::<Option<String>, _>("dom_composeId"),
        "customCertResolver": row.get::<Option<String>, _>("dom_customCertResolver"),
        "applicationId": row.get::<Option<String>, _>("dom_applicationId"),
        "previewDeploymentId": row.get::<Option<String>, _>("dom_previewDeploymentId"),
        "certificateType": row.get::<String, _>("dom_certificateType"),
        "internalPath": row.get::<Option<String>, _>("dom_internalPath"),
        "stripPath": row.get::<bool, _>("dom_stripPath"),
        "middlewares": row.get::<Option<Vec<String>>, _>("dom_middlewares"),
        "forwardAuthEnabled": row.get::<bool, _>("dom_forwardAuthEnabled"),
        "enabled": row.get::<bool, _>("dom_enabled"),
    })
}

fn preview_base_json(row: &PgRow) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    map.insert(
        "previewDeploymentId".to_owned(),
        json!(row.get::<String, _>("previewDeploymentId")),
    );
    map.insert("branch".to_owned(), json!(row.get::<Option<String>, _>("branch")));
    map.insert(
        "imageTag".to_owned(),
        json!(row.get::<Option<String>, _>("imageTag")),
    );
    map.insert(
        "pullRequestId".to_owned(),
        json!(row.get::<Option<String>, _>("pullRequestId")),
    );
    map.insert(
        "pullRequestNumber".to_owned(),
        json!(row.get::<Option<String>, _>("pullRequestNumber")),
    );
    map.insert(
        "pullRequestURL".to_owned(),
        json!(row.get::<Option<String>, _>("pullRequestURL")),
    );
    map.insert(
        "pullRequestTitle".to_owned(),
        json!(row.get::<Option<String>, _>("pullRequestTitle")),
    );
    map.insert(
        "pullRequestCommentId".to_owned(),
        json!(row.get::<Option<String>, _>("pullRequestCommentId")),
    );
    map.insert(
        "previewStatus".to_owned(),
        json!(row.get::<String, _>("previewStatus")),
    );
    map.insert("appName".to_owned(), json!(row.get::<String, _>("appName")));
    map.insert(
        "applicationId".to_owned(),
        json!(row.get::<String, _>("applicationId")),
    );
    map.insert(
        "domainId".to_owned(),
        json!(row.get::<Option<String>, _>("domainId")),
    );
    map.insert(
        "createdAt".to_owned(),
        json!(row.get::<String, _>("createdAt")),
    );
    map.insert("domain".to_owned(), domain_from_joined_row(row));
    map
}

fn deployment_summary_json(row: &PgRow) -> Value {
    json!({
        "deploymentId": row.get::<String, _>("deploymentId"),
        "title": row.get::<String, _>("title"),
        "description": row.get::<Option<String>, _>("description"),
        "status": row.get::<Option<String>, _>("status"),
        "logPath": row.get::<String, _>("logPath"),
        "pid": row.get::<Option<String>, _>("pid"),
        "applicationId": row.get::<Option<String>, _>("applicationId"),
        "composeId": row.get::<Option<String>, _>("composeId"),
        "serverId": row.get::<Option<String>, _>("serverId"),
        "previewDeploymentId": row.get::<Option<String>, _>("previewDeploymentId"),
        "createdAt": row.get::<String, _>("createdAt"),
        "startedAt": row.get::<Option<String>, _>("startedAt"),
        "finishedAt": row.get::<Option<String>, _>("finishedAt"),
        "errorMessage": row.get::<Option<String>, _>("errorMessage"),
        "scheduleId": row.get::<Option<String>, _>("scheduleId"),
        "backupId": row.get::<Option<String>, _>("backupId"),
        "rollbackId": row.get::<Option<String>, _>("rollbackId"),
        "volumeBackupId": row.get::<Option<String>, _>("volumeBackupId"),
        "buildServerId": row.get::<Option<String>, _>("buildServerId"),
    })
}

// ---------------------------------------------------------------------------
// Queue helper (non-blocking, no DB tx held across queue/IO)
// ---------------------------------------------------------------------------

struct EnqueuePreviewRequest<'a> {
    preview_id: &'a str,
    application_id: &'a str,
    app_name: &'a str,
    server_id: Option<&'a str>,
    build_server_id: Option<&'a str>,
    job_type: &'a str,
    title_log: &'a str,
    description_log: &'a str,
}

async fn enqueue_preview_deployment(
    services: &AppServices,
    req: EnqueuePreviewRequest<'_>,
) -> Result<String, TrpcError> {
    validate_safe_segment(req.app_name, "appName").map_err(TrpcError::bad_request)?;
    let deployment_id = generate_id();
    let log_path = resolve_log_file_path(&services.paths, req.app_name, &deployment_id)
        .map_err(TrpcError::bad_request)?;
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "description", "status", "logPath",
            "applicationId", "previewDeploymentId", "serverId", "buildServerId", "createdAt"
        )
        VALUES ($1, $2, $3, 'running'::"deploymentStatus", $4, $5, $6, $7, $8, $9)
        "#,
    )
    .bind(&deployment_id)
    .bind(req.title_log)
    .bind(req.description_log)
    .bind(log_path.to_string_lossy().as_ref())
    .bind(req.application_id)
    .bind(req.preview_id)
    .bind(req.server_id)
    .bind(req.build_server_id)
    .bind(&now_str)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    let job = DeploymentJob {
        server_id: req.server_id.map(str::to_owned),
        target: DeploymentTarget::Application {
            application_id: req.application_id.to_owned(),
        },
        payload: json!({
            "deploymentId": deployment_id,
            "applicationId": req.application_id,
            "previewDeploymentId": req.preview_id,
            "title": req.title_log,
            "description": req.description_log,
            "type": req.job_type,
            "applicationType": "application-preview",
            "server": req.server_id.is_some(),
            "serverId": req.server_id,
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

// ---------------------------------------------------------------------------
// Router registration (6 procedures)
// ---------------------------------------------------------------------------

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. previewDeployment.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("previewDeployment.create", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: CreatePreviewInput = parse_input(input)?;
                let app_id = validate_non_empty_id(&inp.application_id, "applicationId")?;

                let branch = inp
                    .branch
                    .as_deref()
                    .map(validate_branch)
                    .transpose()?;
                let image_tag = inp
                    .tag
                    .as_deref()
                    .map(validate_image_tag)
                    .transpose()?;
                let pr_id = inp
                    .pull_request_id
                    .as_deref()
                    .map(validate_pull_request_id)
                    .transpose()?;
                let pr_number = inp
                    .pull_request_number
                    .as_deref()
                    .map(validate_pull_request_number)
                    .transpose()?;
                let pr_url = inp
                    .pull_request_url
                    .as_deref()
                    .map(validate_pull_request_url)
                    .transpose()?;
                let pr_title = inp
                    .pull_request_title
                    .as_deref()
                    .map(validate_pull_request_title)
                    .transpose()?;

                let app =
                    load_and_authorize_application(&s, &org_id, &perms, &app_id, true, "create")
                        .await?;
                validate_preview_source(&app.source_type, branch.as_deref(), image_tag.as_deref())?;

                // Upsert check for non-PR previews (matching upstream `upsertPreviewDeployment`).
                if pr_id.is_none() {
                    let existing = if let Some(ref b) = branch {
                        sqlx::query(
                            r#"
                            SELECT pd."previewDeploymentId", pd."appName", pd."domainId",
                                   d."host" AS "dom_host", d."https" AS "dom_https"
                            FROM "preview_deployments" pd
                            LEFT JOIN "domain" d ON d."domainId" = pd."domainId"
                            WHERE pd."applicationId" = $1
                              AND pd."branch" = $2
                              AND pd."pullRequestId" IS NULL
                            LIMIT 1
                            "#,
                        )
                        .bind(&app.application_id)
                        .bind(b)
                        .fetch_optional(&s.pool)
                        .await
                        .map_err(map_db_err)?
                    } else if let Some(ref t) = image_tag {
                        sqlx::query(
                            r#"
                            SELECT pd."previewDeploymentId", pd."appName", pd."domainId",
                                   d."host" AS "dom_host", d."https" AS "dom_https"
                            FROM "preview_deployments" pd
                            LEFT JOIN "domain" d ON d."domainId" = pd."domainId"
                            WHERE pd."applicationId" = $1
                              AND pd."imageTag" = $2
                              AND pd."pullRequestId" IS NULL
                            LIMIT 1
                            "#,
                        )
                        .bind(&app.application_id)
                        .bind(t)
                        .fetch_optional(&s.pool)
                        .await
                        .map_err(map_db_err)?
                    } else {
                        None
                    };

                    if let Some(row) = existing {
                        let existing_id: String = row.get("previewDeploymentId");
                        let existing_app_name: String = row.get("appName");
                        let dom_host: Option<String> = row.get("dom_host");
                        let Some(host) = dom_host else {
                            return Err(TrpcError::new(
                                TrpcErrorCode::Conflict,
                                "This preview is already being created",
                            ));
                        };
                        let https: bool = row.get::<Option<bool>, _>("dom_https").unwrap_or(false);
                        let desc = match (&image_tag, &branch) {
                            (Some(t), _) => format!("Tag: {t}"),
                            (_, Some(b)) => format!("Branch: {b}"),
                            _ => String::new(),
                        };
                        enqueue_preview_deployment(
                            &s,
                            EnqueuePreviewRequest {
                                preview_id: &existing_id,
                                application_id: &app.application_id,
                                app_name: &existing_app_name,
                                server_id: app.server_id.as_deref(),
                                build_server_id: app.build_server_id.as_deref(),
                                job_type: "deploy",
                                title_log: "Preview Deployment",
                                description_log: &desc,
                            },
                        )
                        .await?;
                        return Ok(json!({
                            "previewDeploymentId": existing_id,
                            "url": format_domain_url(https, &host),
                        }));
                    }
                }

                // Generate wildcard domain before opening the DB lock transaction.
                let preview_app_name = build_preview_app_name(&app.app_name);
                let wildcard = app
                    .preview_wildcard
                    .as_deref()
                    .filter(|w| !w.trim().is_empty())
                    .unwrap_or("*.sslip.io");
                let host =
                    generate_wildcard_domain(&s, wildcard, &preview_app_name, app.server_ip.as_deref())
                        .await?;

                let preview_id = generate_id();
                let now_str = Utc::now().to_rfc3339();

                // Lock application row to enforce previewLimit atomically without race conditions.
                let mut tx = s.pool.begin().await.map_err(map_db_err)?;
                sqlx::query(
                    r#"SELECT "applicationId" FROM "application" WHERE "applicationId" = $1 FOR NO KEY UPDATE"#,
                )
                .bind(&app.application_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let count: i64 = sqlx::query_scalar(
                    r#"SELECT COUNT(*)::bigint FROM "preview_deployments" WHERE "applicationId" = $1"#,
                )
                .bind(&app.application_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                if count >= i64::from(app.preview_limit.max(0)) {
                    let _ = tx.rollback().await;
                    return Err(TrpcError::new(
                        TrpcErrorCode::PreconditionFailed,
                        format!(
                            "This application reached its limit of {} previews",
                            app.preview_limit
                        ),
                    ));
                }

                let inserted: Option<String> = sqlx::query_scalar(
                    r#"
                    INSERT INTO "preview_deployments" (
                        "previewDeploymentId", "branch", "imageTag",
                        "pullRequestId", "pullRequestNumber", "pullRequestURL", "pullRequestTitle",
                        "previewStatus", "appName", "applicationId", "createdAt"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, 'idle'::"applicationStatus", $8, $9, $10)
                    ON CONFLICT DO NOTHING
                    RETURNING "previewDeploymentId"
                    "#,
                )
                .bind(&preview_id)
                .bind(&branch)
                .bind(&image_tag)
                .bind(&pr_id)
                .bind(&pr_number)
                .bind(&pr_url)
                .bind(&pr_title)
                .bind(&preview_app_name)
                .bind(&app.application_id)
                .bind(&now_str)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                if inserted.is_none() {
                    let _ = tx.rollback().await;
                    return Err(TrpcError::new(
                        TrpcErrorCode::Conflict,
                        "This preview is already being created",
                    ));
                }

                let domain_id = generate_id();
                sqlx::query(
                    r#"
                    INSERT INTO "domain" (
                        "domainId", "host", "https", "port", "path", "domainType",
                        "certificateType", "customCertResolver", "previewDeploymentId",
                        "forwardAuthEnabled", "enabled", "createdAt"
                    )
                    VALUES ($1, $2, $3, $4, $5, 'preview'::"domainType", $6::"certificateType", $7, $8, false, true, $9)
                    "#,
                )
                .bind(&domain_id)
                .bind(&host)
                .bind(app.preview_https)
                .bind(app.preview_port)
                .bind(&app.preview_path)
                .bind(&app.certificate_type)
                .bind(&app.preview_custom_cert_resolver)
                .bind(&preview_id)
                .bind(&now_str)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"UPDATE "preview_deployments" SET "domainId" = $1 WHERE "previewDeploymentId" = $2"#,
                )
                .bind(&domain_id)
                .bind(&preview_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                let desc = match (&image_tag, &branch) {
                    (Some(t), _) => format!("Tag: {t}"),
                    (_, Some(b)) => format!("Branch: {b}"),
                    _ => String::new(),
                };
                enqueue_preview_deployment(
                    &s,
                    EnqueuePreviewRequest {
                        preview_id: &preview_id,
                        application_id: &app.application_id,
                        app_name: &preview_app_name,
                        server_id: app.server_id.as_deref(),
                        build_server_id: app.build_server_id.as_deref(),
                        job_type: "deploy",
                        title_log: "Preview Deployment",
                        description_log: &desc,
                    },
                )
                .await?;

                Ok(json!({
                    "previewDeploymentId": preview_id,
                    "url": format_domain_url(app.preview_https, &host),
                }))
            }
        });
    }

    // 2. previewDeployment.all
    {
        let s = Arc::clone(&services);
        router.register_query("previewDeployment.all", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: ApplicationIdInput = parse_input(input)?;
                let app_id = validate_non_empty_id(&inp.application_id, "applicationId")?;
                load_and_authorize_application(&s, &org_id, &perms, &app_id, false, "read").await?;

                let sql = format!(
                    r#"
                    SELECT
                        pd."previewDeploymentId",
                        pd."branch",
                        pd."imageTag",
                        pd."pullRequestId",
                        pd."pullRequestNumber",
                        pd."pullRequestURL",
                        pd."pullRequestTitle",
                        pd."pullRequestCommentId",
                        pd."previewStatus"::text AS "previewStatus",
                        pd."appName",
                        pd."applicationId",
                        pd."domainId",
                        pd."createdAt",
                        {DOMAIN_COLS}
                    FROM "preview_deployments" pd
                    LEFT JOIN "domain" d ON d."domainId" = pd."domainId"
                    WHERE pd."applicationId" = $1
                    ORDER BY pd."createdAt" DESC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&app_id)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                let preview_ids: Vec<String> = rows
                    .iter()
                    .map(|r| r.get("previewDeploymentId"))
                    .collect();

                let mut deps_by_preview: HashMap<String, Vec<Value>> = HashMap::new();
                if !preview_ids.is_empty() {
                    let dep_rows = sqlx::query(
                        r#"
                        SELECT
                            "deploymentId", "title", "description", "status"::text AS "status",
                            "logPath", "pid", "applicationId", "composeId", "serverId",
                            "previewDeploymentId", "createdAt", "startedAt", "finishedAt",
                            "errorMessage", "scheduleId", "backupId", "rollbackId",
                            "volumeBackupId", "buildServerId"
                        FROM "deployment"
                        WHERE "previewDeploymentId" = ANY($1)
                        ORDER BY "createdAt" DESC
                        "#,
                    )
                    .bind(&preview_ids)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                    for dep_row in dep_rows {
                        if let Some(pid) = dep_row.get::<Option<String>, _>("previewDeploymentId") {
                            deps_by_preview
                                .entry(pid)
                                .or_default()
                                .push(deployment_summary_json(&dep_row));
                        }
                    }
                }

                let out: Vec<Value> = rows
                    .iter()
                    .map(|row| {
                        let pid: String = row.get("previewDeploymentId");
                        let mut obj = preview_base_json(row);
                        obj.insert(
                            "deployments".to_owned(),
                            Value::Array(deps_by_preview.remove(&pid).unwrap_or_default()),
                        );
                        Value::Object(obj)
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 3. previewDeployment.one
    {
        let s = Arc::clone(&services);
        router.register_query("previewDeployment.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: PreviewIdInput = parse_input(input)?;
                let preview_id =
                    validate_non_empty_id(&inp.preview_deployment_id, "previewDeploymentId")?;
                let (preview, row) =
                    load_and_authorize_preview(&s, &org_id, &perms, &preview_id, false, "read")
                        .await?;

                let mut obj = preview_base_json(&row);
                obj.insert(
                    "application".to_owned(),
                    json!({
                        "applicationId": preview.application_id,
                        "serverId": preview.server_id,
                        "buildServerId": preview.build_server_id,
                    }),
                );
                Ok(Value::Object(obj))
            }
        });
    }

    // 4. previewDeployment.delete
    {
        let s = Arc::clone(&services);
        router.register_mutation("previewDeployment.delete", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: PreviewIdInput = parse_input(input)?;
                let preview_id =
                    validate_non_empty_id(&inp.preview_deployment_id, "previewDeploymentId")?;
                let (preview, _) =
                    load_and_authorize_preview(&s, &org_id, &perms, &preview_id, true, "cancel")
                        .await?;

                // Delete preview deployment, its deployments, and its preview domain(s) atomically.
                let mut tx = s.pool.begin().await.map_err(map_db_err)?;
                let locked: Option<String> = sqlx::query_scalar(
                    r#"
                    SELECT "previewDeploymentId"
                    FROM "preview_deployments"
                    WHERE "previewDeploymentId" = $1
                    FOR NO KEY UPDATE
                    "#,
                )
                .bind(&preview.preview_deployment_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                if locked.is_some() {
                    sqlx::query(
                        r#"DELETE FROM "deployment" WHERE "previewDeploymentId" = $1"#,
                    )
                    .bind(&preview.preview_deployment_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    sqlx::query(
                        r#"DELETE FROM "preview_deployments" WHERE "previewDeploymentId" = $1"#,
                    )
                    .bind(&preview.preview_deployment_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    if let Some(ref domain_id) = preview.domain_id {
                        sqlx::query(
                            r#"DELETE FROM "domain" WHERE "domainId" = $1 OR "previewDeploymentId" = $2"#,
                        )
                        .bind(domain_id)
                        .bind(&preview.preview_deployment_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_db_err)?;
                    } else {
                        sqlx::query(
                            r#"DELETE FROM "domain" WHERE "previewDeploymentId" = $1"#,
                        )
                        .bind(&preview.preview_deployment_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_db_err)?;
                    }
                }
                tx.commit().await.map_err(map_db_err)?;

                // Best-effort local Traefik YAML removal (never blocks or holds DB tx).
                if preview.server_id.is_none() && validate_safe_segment(&preview.app_name, "appName").is_ok() {
                    let yaml_path = s
                        .paths
                        .dynamic_traefik_path()
                        .join(format!("{}.yml", preview.app_name));
                    if yaml_path.exists() {
                        let _ = std::fs::remove_file(&yaml_path);
                    }
                }

                Ok(json!(true))
            }
        });
    }

    // 5. previewDeployment.deploy
    {
        let s = Arc::clone(&services);
        router.register_mutation("previewDeployment.deploy", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: PreviewIdInput = parse_input(input)?;
                let preview_id =
                    validate_non_empty_id(&inp.preview_deployment_id, "previewDeploymentId")?;
                let (preview, _) =
                    load_and_authorize_preview(&s, &org_id, &perms, &preview_id, false, "create")
                        .await?;

                let desc = match (&preview.image_tag, &preview.branch) {
                    (Some(t), _) => format!("Tag: {t}"),
                    (_, Some(b)) => format!("Branch: {b}"),
                    _ => String::new(),
                };
                enqueue_preview_deployment(
                    &s,
                    EnqueuePreviewRequest {
                        preview_id: &preview.preview_deployment_id,
                        application_id: &preview.application_id,
                        app_name: &preview.app_name,
                        server_id: preview.server_id.as_deref(),
                        build_server_id: preview.build_server_id.as_deref(),
                        job_type: "deploy",
                        title_log: "Preview Deployment",
                        description_log: &desc,
                    },
                )
                .await?;

                Ok(json!(true))
            }
        });
    }

    // 6. previewDeployment.redeploy
    {
        let s = Arc::clone(&services);
        router.register_mutation("previewDeployment.redeploy", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: RedeployPreviewInput = parse_input(input)?;
                let preview_id =
                    validate_non_empty_id(&inp.preview_deployment_id, "previewDeploymentId")?;
                let title = match inp.title.as_deref() {
                    Some(t) if !t.is_empty() => validate_log_text(t, MAX_LOG_TITLE_LEN, "title")?,
                    _ => "Rebuild Preview Deployment".to_owned(),
                };
                let description = match inp.description.as_deref() {
                    Some(d) => validate_log_text(d, MAX_LOG_DESC_LEN, "description")?,
                    None => String::new(),
                };

                let (preview, _) =
                    load_and_authorize_preview(&s, &org_id, &perms, &preview_id, false, "create")
                        .await?;

                enqueue_preview_deployment(
                    &s,
                    EnqueuePreviewRequest {
                        preview_id: &preview.preview_deployment_id,
                        application_id: &preview.application_id,
                        app_name: &preview.app_name,
                        server_id: preview.server_id.as_deref(),
                        build_server_id: preview.build_server_id.as_deref(),
                        job_type: "redeploy",
                        title_log: &title,
                        description_log: &description,
                    },
                )
                .await?;

                Ok(json!(true))
            }
        });
    }
}
