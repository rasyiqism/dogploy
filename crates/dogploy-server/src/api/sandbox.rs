//! Sandbox container management procedures (`sandbox.*`, 11 procedures).
//!
//! Security invariants:
//! - Enforces upstream RBAC (`sandbox`: `read`, `create`, `delete` — owner/admin only).
//! - Enforces `require_sensitive_verification` on `create`, `kill`, and `remove`.
//! - Cross-org `sandboxId` and `serverId` lookups/mutations fail closed with `NOT_FOUND`.
//! - Never selects, logs, or returns `envVars` (encrypted at rest via `FieldCipher`).
//! - Rejects `\0`, relative paths, and `..` traversal segments on `workdir`, `cwd`,
//!   `listFiles`, `readFile`, and `writeFile`, plus 10 MiB max payload cap on `writeFile`.
//! - No fake execution stubs: `templates` returns the real static upstream catalog,
//!   DB-only metadata operations (`list`, `one`, and `kill`/`remove` when no live
//!   container is attached) operate directly on Postgres, and live container runtime
//!   operations honestly return `NOT_IMPLEMENTED` when the Docker sandbox runtime is
//!   not wired on this host.

use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use dogploy_auth::{can_access_server, MemberPermissions};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};

const SANDBOX_MAX_FILE_BYTES: usize = 10 * 1024 * 1024;
const SANDBOX_MAX_PATH_LEN: usize = 4096;
const SANDBOX_MAX_CMD_LEN: usize = 65_536;
const SANDBOX_MAX_ENV_VARS_LEN: usize = 65_536;
const STUCK_CREATING_SECS: i64 = 10 * 60;
const MIN_TIMEOUT_MS: i32 = 10_000;
const MAX_TIMEOUT_MS: i32 = 24 * 60 * 60 * 1000;
const MIN_MAX_LIFETIME_MS: i64 = 60_000;
const MAX_MAX_LIFETIME_MS: i64 = 24 * 60 * 60 * 1000;

struct SandboxTemplate {
    name: &'static str,
    image: &'static str,
    user: &'static str,
    workdir: &'static str,
    description: &'static str,
    env: &'static [&'static str],
}

const SANDBOX_TEMPLATES: &[SandboxTemplate] = &[
    SandboxTemplate {
        name: "base",
        image: "ubuntu:24.04",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Ubuntu 24.04 with a POSIX shell and coreutils",
        env: &[],
    },
    SandboxTemplate {
        name: "alpine",
        image: "alpine:3.20",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Alpine 3.20, the smallest image (busybox)",
        env: &[],
    },
    SandboxTemplate {
        name: "python",
        image: "python:3.13-slim",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Python 3.13 (pip available)",
        env: &[],
    },
    SandboxTemplate {
        name: "node",
        image: "node:22-slim",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Node.js 22 (npm available)",
        env: &[],
    },
    SandboxTemplate {
        name: "bun",
        image: "oven/bun:1",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Bun 1.x runtime and package manager",
        env: &[],
    },
    SandboxTemplate {
        name: "deno",
        image: "denoland/deno:debian",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Deno 2.x",
        env: &["DENO_DIR=/home/user/.cache/deno"],
    },
    SandboxTemplate {
        name: "go",
        image: "golang:1.24",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Go 1.24",
        env: &[],
    },
    SandboxTemplate {
        name: "rust",
        image: "rust:1-slim",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Rust stable (cargo available)",
        env: &[
            "CARGO_HOME=/home/user/.cargo",
            "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ],
    },
    SandboxTemplate {
        name: "ruby",
        image: "ruby:3.3-slim",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Ruby 3.3 (gem and bundler available)",
        env: &[
            "GEM_HOME=/home/user/.gem",
            "BUNDLE_APP_CONFIG=/home/user/.bundle",
            "PATH=/home/user/.gem/bin:/usr/local/bundle/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ],
    },
    SandboxTemplate {
        name: "java",
        image: "eclipse-temurin:21-jdk",
        user: "1000:1000",
        workdir: "/home/user",
        description: "Java 21 JDK (Eclipse Temurin)",
        env: &[],
    },
    SandboxTemplate {
        name: "php",
        image: "php:8.3-cli",
        user: "1000:1000",
        workdir: "/home/user",
        description: "PHP 8.3 CLI",
        env: &[],
    },
];

fn find_template(name: &str) -> Option<&'static SandboxTemplate> {
    SANDBOX_TEMPLATES.iter().find(|t| t.name == name)
}

fn validate_sandbox_path(path: &str) -> Result<(), TrpcError> {
    if path.is_empty() || path.len() > SANDBOX_MAX_PATH_LEN {
        return Err(TrpcError::bad_request(
            "Path must be between 1 and 4096 bytes",
        ));
    }
    if path.contains('\0') {
        return Err(TrpcError::bad_request("Path must not contain NUL bytes"));
    }
    if !path.starts_with('/') {
        return Err(TrpcError::bad_request("Path must be absolute"));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(TrpcError::bad_request(
            "Path must not contain traversal segments",
        ));
    }
    Ok(())
}

fn validate_runtime_name(runtime: &str) -> Result<(), TrpcError> {
    let mut chars = runtime.chars();
    let Some(first) = chars.next() else {
        return Err(TrpcError::bad_request("Invalid runtime name"));
    };
    if runtime.len() > 64 || !first.is_ascii_alphanumeric() {
        return Err(TrpcError::bad_request("Invalid runtime name"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return Err(TrpcError::bad_request("Invalid runtime name"));
    }
    Ok(())
}

fn validate_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn format_opt_dt(dt: Option<DateTime<Utc>>) -> Value {
    match dt {
        Some(v) => Value::String(v.to_rfc3339_opts(SecondsFormat::Millis, true)),
        None => Value::Null,
    }
}

/// Serializes a `public.sandbox` row without `envVars` (never exposes secrets/ciphertext).
fn row_to_sandbox_json(row: &sqlx::postgres::PgRow, include_server: bool) -> Value {
    let expires_at: Option<DateTime<Utc>> = row.get("expiresAt");
    let deadline_at: DateTime<Utc> = row.get("deadlineAt");
    let last_activity_at: Option<DateTime<Utc>> = row.get("lastActivityAt");
    let killed_at: Option<DateTime<Utc>> = row.get("killedAt");

    let mut obj = json!({
        "sandboxId": row.get::<String, _>("sandboxId"),
        "name": row.get::<String, _>("name"),
        "organizationId": row.get::<String, _>("organizationId"),
        "serverId": row.get::<Option<String>, _>("serverId"),
        "image": row.get::<String, _>("image"),
        "template": row.get::<Option<String>, _>("template"),
        "containerId": row.get::<Option<String>, _>("containerId"),
        "status": row.get::<String, _>("status"),
        "cpu": row.get::<f32, _>("cpu"),
        "memoryMb": row.get::<i32, _>("memoryMb"),
        "pidsLimit": row.get::<i32, _>("pidsLimit"),
        "timeoutMs": row.get::<i32, _>("timeoutMs"),
        "expiresAt": format_opt_dt(expires_at),
        "deadlineAt": deadline_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        "lastActivityAt": format_opt_dt(last_activity_at),
        "networkMode": row.get::<String, _>("networkMode"),
        "workdir": row.get::<String, _>("workdir"),
        "user": row.get::<Option<String>, _>("user"),
        "runtime": row.get::<Option<String>, _>("runtime"),
        "createdAt": row.get::<String, _>("createdAt"),
        "killedAt": format_opt_dt(killed_at),
    });

    if include_server {
        let srv_id: Option<String> = row.get("srv_serverId");
        let server = srv_id.map(|id| {
            json!({
                "serverId": id,
                "name": row.get::<Option<String>, _>("srv_name"),
                "serverStatus": row.get::<Option<String>, _>("srv_serverStatus"),
            })
        });
        if let Some(map) = obj.as_object_mut() {
            map.insert("server".to_owned(), server.unwrap_or(Value::Null));
        }
    }

    obj
}

async fn ensure_server_in_org_and_accessible(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<(), TrpcError> {
    let exists: Option<String> = sqlx::query_scalar(
        r#"SELECT "serverId" FROM "server" WHERE "serverId" = $1 AND "organizationId" = $2 LIMIT 1"#,
    )
    .bind(server_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    if exists.is_none() {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    }

    if !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Unauthorized,
            "You are not authorized to access this server",
        ));
    }

    Ok(())
}

/// Fetches a sandbox strictly scoped to `org_id`, settles expired/stuck status, and
/// verifies server access. Cross-org lookups always return `NOT_FOUND`.
async fn find_accessible_sandbox(
    services: &AppServices,
    sandbox_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
) -> Result<(String, Option<String>, Value), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            sb."sandboxId",
            sb."name",
            sb."organizationId",
            sb."serverId",
            sb."image",
            sb."template",
            sb."containerId",
            sb."status"::text AS "status",
            sb."cpu",
            sb."memoryMb",
            sb."pidsLimit",
            sb."timeoutMs",
            sb."expiresAt",
            sb."deadlineAt",
            sb."lastActivityAt",
            sb."networkMode"::text AS "networkMode",
            sb."workdir",
            sb."user",
            sb."runtime",
            sb."createdAt",
            sb."killedAt",
            srv."serverId" AS "srv_serverId",
            srv."name" AS "srv_name",
            srv."serverStatus"::text AS "srv_serverStatus"
        FROM "sandbox" sb
        LEFT JOIN "server" srv
            ON srv."serverId" = sb."serverId" AND srv."organizationId" = sb."organizationId"
        WHERE sb."sandboxId" = $1 AND sb."organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(sandbox_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Sandbox not found"));
    };

    let server_id: Option<String> = row.get("serverId");
    if let Some(ref sid) = server_id {
        if !can_access_server(perms, sid) {
            return Err(TrpcError::new(
                TrpcErrorCode::Unauthorized,
                "You are not authorized to access this server",
            ));
        }
    }

    let mut status: String = row.get("status");
    let container_id: Option<String> = row.get("containerId");
    let expires_at: Option<DateTime<Utc>> = row.get("expiresAt");
    let deadline_at: DateTime<Utc> = row.get("deadlineAt");
    let created_at: String = row.get("createdAt");
    let mut json_val = row_to_sandbox_json(&row, true);

    let now = Utc::now();
    if status == "running" {
        let ends_at = expires_at
            .map(|e| e.min(deadline_at))
            .unwrap_or(deadline_at);
        if ends_at <= now {
            let updated = sqlx::query(
                r#"
                UPDATE "sandbox"
                SET "status" = 'killed'::"sandboxStatus", "killedAt" = LEAST("expiresAt", "deadlineAt")
                WHERE "sandboxId" = $1 AND "organizationId" = $2 AND "status" = 'running'::"sandboxStatus"
                RETURNING "status"::text AS "status", "killedAt"
                "#,
            )
            .bind(sandbox_id)
            .bind(org_id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?;
            if let Some(u) = updated {
                status = u.get("status");
                let killed_at: Option<DateTime<Utc>> = u.get("killedAt");
                if let Some(map) = json_val.as_object_mut() {
                    map.insert("status".to_owned(), Value::String(status.clone()));
                    map.insert("killedAt".to_owned(), format_opt_dt(killed_at));
                }
            }
        }
    } else if status == "creating" {
        if let Ok(parsed) = DateTime::parse_from_rfc3339(&created_at) {
            if parsed.with_timezone(&Utc) + chrono::Duration::seconds(STUCK_CREATING_SECS) <= now {
                sqlx::query(
                    r#"
                    UPDATE "sandbox"
                    SET "status" = 'error'::"sandboxStatus"
                    WHERE "sandboxId" = $1 AND "organizationId" = $2 AND "status" = 'creating'::"sandboxStatus"
                    "#,
                )
                .bind(sandbox_id)
                .bind(org_id)
                .execute(&services.pool)
                .await
                .map_err(map_db_err)?;
                status = "error".to_owned();
                if let Some(map) = json_val.as_object_mut() {
                    map.insert("status".to_owned(), Value::String(status.clone()));
                }
            }
        }
    }

    Ok((status, container_id, json_val))
}

fn assert_sandbox_running(status: &str, container_id: Option<&str>) -> Result<(), TrpcError> {
    if status != "running" || container_id.is_none() {
        return Err(TrpcError::new(
            TrpcErrorCode::PreconditionFailed,
            format!("Sandbox is {status}"),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FindOneInput {
    sandbox_id: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ListInput {
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: Option<String>,
    template: Option<String>,
    image: Option<String>,
    server_id: Option<String>,
    cpu: Option<f64>,
    memory_mb: Option<i64>,
    pids_limit: Option<i64>,
    timeout_ms: Option<i64>,
    max_lifetime_ms: Option<i64>,
    network_mode: Option<String>,
    env_vars: Option<String>,
    workdir: Option<String>,
    runtime: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecInput {
    sandbox_id: String,
    cmd: String,
    cwd: Option<String>,
    env: Option<HashMap<String, String>>,
    timeout_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WriteFileInput {
    sandbox_id: String,
    path: String,
    content: String,
    #[serde(default = "default_utf8")]
    encoding: String,
    mode: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadFileInput {
    sandbox_id: String,
    path: String,
    #[serde(default = "default_utf8")]
    encoding: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListFilesInput {
    sandbox_id: String,
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetTimeoutInput {
    sandbox_id: String,
    timeout_ms: i32,
}

fn default_utf8() -> String {
    "utf8".to_owned()
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. sandbox.templates
    {
        let services = Arc::clone(&services);
        router.register_query("sandbox.templates", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, _, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "read")?;

                let items: Vec<Value> = SANDBOX_TEMPLATES
                    .iter()
                    .map(|t| {
                        let mut obj = json!({
                            "name": t.name,
                            "image": t.image,
                            "user": t.user,
                            "workdir": t.workdir,
                            "description": t.description,
                        });
                        if !t.env.is_empty() {
                            if let Some(map) = obj.as_object_mut() {
                                map.insert("env".to_owned(), json!(t.env));
                            }
                        }
                        obj
                    })
                    .collect();

                Ok(Value::Array(items))
            }
        });
    }

    // 2. sandbox.create
    {
        let services = Arc::clone(&services);
        router.register_mutation("sandbox.create", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "create")?;
                require_sensitive_verification(
                    &services,
                    &session.session_id,
                    is_api_key_request(&ctx),
                )
                .await?;

                let parsed: CreateInput = parse_input(input)?;
                if let Some(ref name) = parsed.name {
                    if name.is_empty() || name.len() > 64 {
                        return Err(TrpcError::bad_request(
                            "Sandbox name must be between 1 and 64 characters",
                        ));
                    }
                }

                if parsed.template.is_none() && parsed.image.is_none() {
                    return Err(TrpcError::bad_request(
                        "Either template or image is required",
                    ));
                }

                if let Some(ref tpl) = parsed.template {
                    if find_template(tpl).is_none() {
                        return Err(TrpcError::bad_request(format!(
                            "Unknown sandbox template: {tpl}"
                        )));
                    }
                }

                if let Some(ref img) = parsed.image {
                    if img.is_empty() || img.len() > 255 {
                        return Err(TrpcError::bad_request(
                            "Image must be between 1 and 255 characters",
                        ));
                    }
                }

                if let Some(cpu) = parsed.cpu {
                    if !(0.1..=64.0).contains(&cpu) || !cpu.is_finite() {
                        return Err(TrpcError::bad_request("cpu must be between 0.1 and 64"));
                    }
                }
                if let Some(mem) = parsed.memory_mb {
                    if !(64..=262_144).contains(&mem) {
                        return Err(TrpcError::bad_request(
                            "memoryMb must be between 64 and 262144",
                        ));
                    }
                }
                if let Some(pids) = parsed.pids_limit {
                    if !(16..=65_536).contains(&pids) {
                        return Err(TrpcError::bad_request(
                            "pidsLimit must be between 16 and 65536",
                        ));
                    }
                }
                if let Some(timeout) = parsed.timeout_ms {
                    if !(i64::from(MIN_TIMEOUT_MS)..=i64::from(MAX_TIMEOUT_MS)).contains(&timeout) {
                        return Err(TrpcError::bad_request(
                            "timeoutMs must be between 10000 and 86400000",
                        ));
                    }
                }
                if let Some(lifetime) = parsed.max_lifetime_ms {
                    if !(MIN_MAX_LIFETIME_MS..=MAX_MAX_LIFETIME_MS).contains(&lifetime) {
                        return Err(TrpcError::bad_request(
                            "maxLifetimeMs must be between 60000 and 86400000",
                        ));
                    }
                }
                if let Some(ref mode) = parsed.network_mode {
                    if !matches!(mode.as_str(), "isolated" | "internet") {
                        return Err(TrpcError::bad_request(
                            "networkMode must be 'isolated' or 'internet'",
                        ));
                    }
                }
                if let Some(ref env_vars) = parsed.env_vars {
                    if env_vars.len() > SANDBOX_MAX_ENV_VARS_LEN {
                        return Err(TrpcError::bad_request(
                            "envVars exceeds maximum length of 65536 bytes",
                        ));
                    }
                    // Verify encryption succeeds before any runtime step.
                    let _ = services.cipher.encrypt(env_vars).map_err(|e| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to encrypt sandbox envVars: {e}"),
                        )
                    })?;
                }
                if let Some(ref workdir) = parsed.workdir {
                    validate_sandbox_path(workdir)?;
                }
                if let Some(ref runtime) = parsed.runtime {
                    validate_runtime_name(runtime)?;
                }

                if let Some(ref server_id) = parsed.server_id {
                    ensure_server_in_org_and_accessible(&services, &org_id, &perms, server_id)
                        .await?;
                }

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Sandbox container runtime execution is not enabled on this host",
                ))
            }
        });
    }

    // 3. sandbox.one
    {
        let services = Arc::clone(&services);
        router.register_query("sandbox.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "read")?;

                let parsed: FindOneInput = parse_input(input)?;
                if parsed.sandbox_id.is_empty() {
                    return Err(TrpcError::bad_request("sandboxId is required"));
                }

                let (_, _, sandbox) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;
                Ok(sandbox)
            }
        });
    }

    // 4. sandbox.list
    {
        let services = Arc::clone(&services);
        router.register_query("sandbox.list", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "read")?;

                let has_server_filter = input
                    .as_object()
                    .map(|m| m.contains_key("serverId"))
                    .unwrap_or(false);
                let parsed: ListInput = if input.is_null() {
                    ListInput::default()
                } else {
                    parse_input(input)?
                };

                if let Some(ref server_id) = parsed.server_id {
                    ensure_server_in_org_and_accessible(&services, &org_id, &perms, server_id)
                        .await?;
                }

                let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                    r#"
                    SELECT
                        "sandboxId",
                        "name",
                        "organizationId",
                        "serverId",
                        "image",
                        "template",
                        "containerId",
                        "status"::text AS "status",
                        "cpu",
                        "memoryMb",
                        "pidsLimit",
                        "timeoutMs",
                        "expiresAt",
                        "deadlineAt",
                        "lastActivityAt",
                        "networkMode"::text AS "networkMode",
                        "workdir",
                        "user",
                        "runtime",
                        "createdAt",
                        "killedAt"
                    FROM "sandbox"
                    WHERE "organizationId" = 
                    "#,
                );
                qb.push_bind(&org_id);

                if has_server_filter {
                    match &parsed.server_id {
                        Some(sid) => {
                            qb.push(r#" AND "serverId" = "#);
                            qb.push_bind(sid);
                        }
                        None => {
                            qb.push(r#" AND "serverId" IS NULL"#);
                        }
                    }
                }

                qb.push(r#" ORDER BY "createdAt" DESC"#);

                let rows = qb.build().fetch_all(&services.pool).await.map_err(map_db_err)?;

                let items: Vec<Value> = rows
                    .iter()
                    .filter(|row| {
                        let sid: Option<String> = row.get("serverId");
                        match sid {
                            Some(id) => can_access_server(&perms, &id),
                            None => true,
                        }
                    })
                    .map(|row| row_to_sandbox_json(row, false))
                    .collect();

                Ok(Value::Array(items))
            }
        });
    }

    // 5. sandbox.exec
    {
        let services = Arc::clone(&services);
        router.register_mutation("sandbox.exec", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "create")?;

                let parsed: ExecInput = parse_input(input)?;
                if parsed.cmd.is_empty() || parsed.cmd.len() > SANDBOX_MAX_CMD_LEN {
                    return Err(TrpcError::bad_request(
                        "cmd must be between 1 and 65536 bytes",
                    ));
                }
                if let Some(ref cwd) = parsed.cwd {
                    validate_sandbox_path(cwd)?;
                }
                if let Some(ref env) = parsed.env {
                    for key in env.keys() {
                        if !validate_env_key(key) {
                            return Err(TrpcError::bad_request(format!(
                                "Invalid environment variable name: {key}"
                            )));
                        }
                    }
                }
                if let Some(timeout) = parsed.timeout_ms {
                    if !(1000..=600_000).contains(&timeout) {
                        return Err(TrpcError::bad_request(
                            "timeoutMs must be between 1000 and 600000",
                        ));
                    }
                }

                let (status, container_id, _) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;
                assert_sandbox_running(&status, container_id.as_deref())?;

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Sandbox exec runtime is not enabled on this host",
                ))
            }
        });
    }

    // 6. sandbox.writeFile
    {
        let services = Arc::clone(&services);
        router.register_mutation("sandbox.writeFile", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "create")?;

                let parsed: WriteFileInput = parse_input(input)?;
                validate_sandbox_path(&parsed.path)?;

                let byte_len = match parsed.encoding.as_str() {
                    "utf8" => parsed.content.len(),
                    "base64" => STANDARD
                        .decode(&parsed.content)
                        .map_err(|_| TrpcError::bad_request("Invalid base64 content"))?
                        .len(),
                    _ => {
                        return Err(TrpcError::bad_request(
                            "encoding must be 'utf8' or 'base64'",
                        ))
                    }
                };
                if byte_len > SANDBOX_MAX_FILE_BYTES {
                    return Err(TrpcError::new(
                        TrpcErrorCode::PayloadTooLarge,
                        format!("File exceeds the {SANDBOX_MAX_FILE_BYTES} byte limit"),
                    ));
                }
                if let Some(mode) = parsed.mode {
                    if !(0..=0o7777).contains(&mode) {
                        return Err(TrpcError::bad_request("mode must be between 0 and 0o7777"));
                    }
                }

                let (status, container_id, _) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;
                assert_sandbox_running(&status, container_id.as_deref())?;

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Sandbox file write runtime is not enabled on this host",
                ))
            }
        });
    }

    // 7. sandbox.readFile
    {
        let services = Arc::clone(&services);
        router.register_query("sandbox.readFile", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "read")?;

                let parsed: ReadFileInput = parse_input(input)?;
                validate_sandbox_path(&parsed.path)?;
                if !matches!(parsed.encoding.as_str(), "utf8" | "base64") {
                    return Err(TrpcError::bad_request(
                        "encoding must be 'utf8' or 'base64'",
                    ));
                }

                let (status, container_id, _) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;
                assert_sandbox_running(&status, container_id.as_deref())?;

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Sandbox file read runtime is not enabled on this host",
                ))
            }
        });
    }

    // 8. sandbox.listFiles
    {
        let services = Arc::clone(&services);
        router.register_query("sandbox.listFiles", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "read")?;

                let parsed: ListFilesInput = parse_input(input)?;
                if let Some(ref path) = parsed.path {
                    validate_sandbox_path(path)?;
                }

                let (status, container_id, _) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;
                assert_sandbox_running(&status, container_id.as_deref())?;

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Sandbox file listing runtime is not enabled on this host",
                ))
            }
        });
    }

    // 9. sandbox.setTimeout
    {
        let services = Arc::clone(&services);
        router.register_mutation("sandbox.setTimeout", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "create")?;

                let parsed: SetTimeoutInput = parse_input(input)?;
                if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&parsed.timeout_ms) {
                    return Err(TrpcError::bad_request(
                        "timeoutMs must be between 10000 and 86400000",
                    ));
                }

                let (status, container_id, _) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;
                assert_sandbox_running(&status, container_id.as_deref())?;

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Sandbox timeout update runtime is not enabled on this host",
                ))
            }
        });
    }

    // 10. sandbox.kill
    {
        let services = Arc::clone(&services);
        router.register_mutation("sandbox.kill", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "create")?;
                require_sensitive_verification(
                    &services,
                    &session.session_id,
                    is_api_key_request(&ctx),
                )
                .await?;

                let parsed: FindOneInput = parse_input(input)?;
                let (status, container_id, existing) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;

                if container_id.is_some() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotImplemented,
                        "Sandbox container teardown runtime is not enabled on this host",
                    ));
                }

                if status == "killed" {
                    return Ok(existing);
                }

                let row = sqlx::query(
                    r#"
                    UPDATE "sandbox"
                    SET "status" = 'killed'::"sandboxStatus", "killedAt" = now()
                    WHERE "sandboxId" = $1 AND "organizationId" = $2
                    RETURNING
                        "sandboxId",
                        "name",
                        "organizationId",
                        "serverId",
                        "image",
                        "template",
                        "containerId",
                        "status"::text AS "status",
                        "cpu",
                        "memoryMb",
                        "pidsLimit",
                        "timeoutMs",
                        "expiresAt",
                        "deadlineAt",
                        "lastActivityAt",
                        "networkMode"::text AS "networkMode",
                        "workdir",
                        "user",
                        "runtime",
                        "createdAt",
                        "killedAt"
                    "#,
                )
                .bind(&parsed.sandbox_id)
                .bind(&org_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                Ok(match row {
                    Some(r) => row_to_sandbox_json(&r, false),
                    None => Value::Null,
                })
            }
        });
    }

    // 11. sandbox.remove
    {
        let services = Arc::clone(&services);
        router.register_mutation("sandbox.remove", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "sandbox", "delete")?;
                require_sensitive_verification(
                    &services,
                    &session.session_id,
                    is_api_key_request(&ctx),
                )
                .await?;

                let parsed: FindOneInput = parse_input(input)?;
                let (_, container_id, _) =
                    find_accessible_sandbox(&services, &parsed.sandbox_id, &org_id, &perms).await?;

                if container_id.is_some() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotImplemented,
                        "Sandbox container teardown runtime is not enabled on this host",
                    ));
                }

                sqlx::query(
                    r#"DELETE FROM "sandbox" WHERE "sandboxId" = $1 AND "organizationId" = $2"#,
                )
                .bind(&parsed.sandbox_id)
                .bind(&org_id)
                .execute(&services.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }
}
