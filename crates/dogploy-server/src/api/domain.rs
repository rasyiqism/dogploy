//! Port of upstream `domain` tRPC router (11 procedures) with Traefik YAML sync.
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx`, verifies owning
//!   service membership and `MemberPermissions` (`domain:*`) BEFORE any DB
//!   write, Traefik YAML sync, DNS check, or SSH call.
//! - `host`, `path`, `internalPath`, `serviceName`, `customCertResolver`, and
//!   `middlewares` are strictly validated to prevent Traefik rule injection
//!   before writing any DB row or YAML file.
//! - `forwardAuthEnabled` is always forced `false` (no proprietary forward-auth).
//! - Remote Traefik YAML sync uses `SshPool::exec_with_stdin` + `shell_quote`
//!   so YAML content is never interpolated into a shell command string.
//! - No DB transaction is held across filesystem or SSH I/O.

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::can_access_server;
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_traefik::{
    build_app_dynamic_yaml, BasicAuthSpec, CertificateType, DomainSpec, RedirectSpec,
};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use rand::Rng as _;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, map_db_err, parse_input, require_org_ctx,
    require_permission, AppServices,
};
use crate::api::redirects::{check_application_access, check_compose_access};

const DOMAIN_COLS: &str = r#"
    "domainId", "host", "https", "port", "customEntrypoint", "path", "serviceName",
    "domainType"::text AS "domainType", "uniqueConfigKey", "createdAt",
    "composeId", "customCertResolver", "applicationId", "previewDeploymentId",
    "certificateType"::text AS "certificateType", "internalPath", "stripPath",
    "middlewares", "forwardAuthEnabled", "enabled"
"#;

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
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(TrpcError::bad_request("Invalid domain host label"));
        }
    }
    Ok(raw.to_owned())
}

fn validate_domain_path(raw: &str, field: &str) -> Result<String, TrpcError> {
    if !raw.starts_with('/')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'-'))
        || raw.split('/').any(|seg| seg == "..")
    {
        return Err(TrpcError::bad_request(format!(
            "Invalid {field}: must start with '/' and contain only safe URL path characters"
        )));
    }
    Ok(raw.to_owned())
}

fn validate_port(port: i32) -> Result<i32, TrpcError> {
    if !(1..=65535).contains(&port) {
        return Err(TrpcError::bad_request(
            "port must be between 1 and 65535",
        ));
    }
    Ok(port)
}

fn validate_cert_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "letsencrypt" => Ok("letsencrypt"),
        "none" => Ok("none"),
        "custom" => Ok("custom"),
        _ => Err(TrpcError::bad_request(format!(
            "Invalid certificateType: {raw}"
        ))),
    }
}

fn validate_domain_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "application" => Ok("application"),
        "compose" => Ok("compose"),
        "preview" => Ok("preview"),
        _ => Err(TrpcError::bad_request(format!(
            "Invalid domainType: {raw}"
        ))),
    }
}

fn validate_ident_opt(raw: &str, field: &str) -> Result<String, TrpcError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.len() > 128
        || raw.starts_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(TrpcError::bad_request(format!("Invalid {field}")));
    }
    Ok(raw.to_owned())
}

fn validate_middleware_list(mws: &[String]) -> Result<Vec<String>, TrpcError> {
    for name in mws {
        let valid_chars = name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'));
        let valid_provider = match name.split_once('@') {
            None => true,
            Some((mw, provider)) => {
                !mw.is_empty() && !provider.is_empty() && !provider.contains('@')
            }
        };
        if name.is_empty()
            || name.len() > 192
            || name.starts_with('.')
            || name.starts_with('-')
            || name.contains("..")
            || !valid_chars
            || !valid_provider
        {
            return Err(TrpcError::bad_request(format!(
                "Invalid middleware name: {name}"
            )));
        }
    }
    Ok(mws.to_vec())
}

fn domain_row_to_json(row: &PgRow) -> Value {
    json!({
        "domainId": row.get::<String, _>("domainId"),
        "host": row.get::<String, _>("host"),
        "https": row.get::<bool, _>("https"),
        "port": row.get::<Option<i32>, _>("port"),
        "customEntrypoint": row.get::<Option<String>, _>("customEntrypoint"),
        "path": row.get::<Option<String>, _>("path"),
        "serviceName": row.get::<Option<String>, _>("serviceName"),
        "domainType": row.get::<Option<String>, _>("domainType"),
        "uniqueConfigKey": row.get::<i32, _>("uniqueConfigKey"),
        "createdAt": row.get::<String, _>("createdAt"),
        "composeId": row.get::<Option<String>, _>("composeId"),
        "customCertResolver": row.get::<Option<String>, _>("customCertResolver"),
        "applicationId": row.get::<Option<String>, _>("applicationId"),
        "previewDeploymentId": row.get::<Option<String>, _>("previewDeploymentId"),
        "certificateType": row.get::<String, _>("certificateType"),
        "internalPath": row.get::<Option<String>, _>("internalPath"),
        "stripPath": row.get::<bool, _>("stripPath"),
        "middlewares": row.get::<Option<Vec<String>>, _>("middlewares").unwrap_or_default(),
        "forwardAuthEnabled": false,
        "enabled": row.get::<bool, _>("enabled"),
    })
}

async fn resolve_preview_app_id(
    services: &AppServices,
    preview_id: &str,
) -> Result<(String, String), TrpcError> {
    let row = sqlx::query(
        r#"SELECT "applicationId", "appName" FROM "preview_deployments" WHERE "previewDeploymentId" = $1 LIMIT 1"#,
    )
    .bind(preview_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;
    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Preview deployment not found",
        ));
    };
    Ok((row.get("applicationId"), row.get("appName")))
}

async fn load_server_in_org(
    services: &AppServices,
    org_id: &str,
    perms: &dogploy_auth::MemberPermissions,
    server_id: &str,
) -> Result<(String, Option<SshTarget>), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."organizationId", s."ipAddress", s."port", s."username", k."privateKey" AS private_key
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
    let srv_org_id: String = row.get("organizationId");
    if srv_org_id != org_id || !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

    let ip: String = row.get("ipAddress");
    let target = (|| {
        let enc: Option<String> = row.get("private_key");
        let enc = enc.filter(|s| !s.is_empty())?;
        let pem = services.cipher.decrypt(&enc).ok()?;
        let port = u16::try_from(row.get::<i32, _>("port")).ok()?;
        Some(SshTarget {
            server_id: row.get("serverId"),
            host: ip.clone(),
            port,
            username: row.get("username"),
            private_key_pem: pem,
            host_key_fingerprint: None,
        })
    })();

    Ok((ip, target))
}

async fn sync_app_traefik_yaml(
    services: &AppServices,
    application_id: &str,
    app_name: &str,
    server_id: Option<&str>,
) {
    sync_app_traefik_yaml_with_deps(
        &services.pool,
        &services.cipher,
        &services.ssh,
        &services.paths,
        application_id,
        app_name,
        server_id,
    )
    .await;
}

pub(crate) async fn sync_app_traefik_yaml_with_deps(
    pool: &dogploy_db::PgPool,
    cipher: &dogploy_crypto::FieldCipher,
    ssh: &dogploy_runtime::SshPool,
    paths: &dogploy_runtime::BasePaths,
    application_id: &str,
    app_name: &str,
    server_id: Option<&str>,
) {
    let rows = match sqlx::query(
        &format!(
            r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "applicationId" = $1 AND "enabled" = true ORDER BY "uniqueConfigKey" ASC"#
        ),
    )
    .bind(application_id)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(error = %err, app_id = %application_id, "failed to load domains for Traefik sync");
            return;
        }
    };

    let dynamic_dir = paths.dynamic_traefik_path();
    let file_name = format!("{app_name}.yml");

    if rows.is_empty() {
        if let Some(sid) = server_id {
            if let Ok(Some(target)) = load_server_target_with_deps(pool, cipher, sid).await {
                let remote_path = format!("/etc/dokploy/traefik/dynamic/{file_name}");
                if let Ok(q_path) = shell_quote(&remote_path) {
                    let cmd = format!("rm -f {q_path}");
                    if let Err(err) = ssh.exec(&target, &cmd).await {
                        tracing::warn!(error = %err, server_id = %sid, "failed to remove remote Traefik YAML");
                    }
                }
            }
        } else {
            let local_path = dynamic_dir.join(&file_name);
            if local_path.exists() {
                if let Err(err) = std::fs::remove_file(&local_path) {
                    tracing::warn!(error = %err, path = %local_path.display(), "failed to remove local Traefik YAML");
                }
            }
        }
        return;
    }

    let domain_specs: Vec<DomainSpec> = rows
        .iter()
        .map(|row| {
            let ct = match row.get::<String, _>("certificateType").as_str() {
                "letsencrypt" => CertificateType::LetsEncrypt,
                "custom" => CertificateType::Custom,
                _ => CertificateType::None,
            };
            let port_i32 = row.get::<Option<i32>, _>("port").unwrap_or(3000);
            let port = u16::try_from(port_i32.clamp(1, 65535)).unwrap_or(3000);
            DomainSpec {
                host: row.get("host"),
                path: row.get("path"),
                internal_path: row.get("internalPath"),
                strip_path: row.get("stripPath"),
                port,
                https: row.get("https"),
                certificate_type: ct,
                custom_cert_resolver: row.get("customCertResolver"),
                service_name: row.get::<Option<String>, _>("serviceName").unwrap_or_default(),
                middlewares: row
                    .get::<Option<Vec<String>>, _>("middlewares")
                    .unwrap_or_default(),
            }
        })
        .collect();

    let redirects: Vec<RedirectSpec> = sqlx::query(
        r#"SELECT "uniqueConfigKey", "regex", "replacement", "permanent" FROM "redirect" WHERE "applicationId" = $1 ORDER BY "uniqueConfigKey" ASC"#,
    )
    .bind(application_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| RedirectSpec {
        id: r.get::<i32, _>("uniqueConfigKey").to_string(),
        regex: r.get("regex"),
        replacement: r.get("replacement"),
        permanent: r.get("permanent"),
    })
    .collect();

    let security_rows = sqlx::query(
        r#"SELECT "username", "password" FROM "security" WHERE "applicationId" = $1 ORDER BY "securityId" ASC"#,
    )
    .bind(application_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let basic_auth: Vec<BasicAuthSpec> = if security_rows.is_empty() {
        Vec::new()
    } else {
        vec![BasicAuthSpec {
            id: "1".to_owned(),
            users: security_rows
                .into_iter()
                .map(|r| {
                    let u: String = r.get("username");
                    let p: String = r.get("password");
                    format!("{u}:{p}")
                })
                .collect(),
        }]
    };

    let yaml = match build_app_dynamic_yaml(app_name, &domain_specs, &redirects, &basic_auth) {
        Ok(y) => y,
        Err(err) => {
            tracing::warn!(error = %err, app_name = %app_name, "failed to build Traefik YAML");
            return;
        }
    };

    if let Some(sid) = server_id {
        if let Ok(Some(target)) = load_server_target_with_deps(pool, cipher, sid).await {
            let remote_dir = "/etc/dokploy/traefik/dynamic";
            let remote_path = format!("{remote_dir}/{file_name}");
            if let (Ok(q_dir), Ok(q_path)) = (shell_quote(remote_dir), shell_quote(&remote_path)) {
                let cmd = format!("mkdir -p {q_dir} && cat > {q_path}");
                if let Err(err) = ssh
                    .exec_with_stdin(&target, &cmd, yaml.as_bytes())
                    .await
                {
                    tracing::warn!(error = %err, server_id = %sid, "failed to sync remote Traefik YAML");
                }
            }
        }
    } else {
        if let Err(err) = std::fs::create_dir_all(&dynamic_dir) {
            tracing::warn!(error = %err, dir = %dynamic_dir.display(), "failed to create dynamic traefik dir");
            return;
        }
        let local_path = dynamic_dir.join(&file_name);
        if let Err(err) = std::fs::write(&local_path, yaml.as_bytes()) {
            tracing::warn!(error = %err, path = %local_path.display(), "failed to write local Traefik YAML");
        }
    }
}

async fn load_server_target_with_deps(
    pool: &dogploy_db::PgPool,
    cipher: &dogploy_crypto::FieldCipher,
    server_id: &str,
) -> Result<Option<SshTarget>, TrpcError> {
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
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let enc: Option<String> = row.get("private_key");
    let Some(enc) = enc.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Ok(pem) = cipher.decrypt(&enc) else {
        return Ok(None);
    };
    let Ok(port) = u16::try_from(row.get::<i32, _>("port")) else {
        return Ok(None);
    };
    Ok(Some(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem: pem,
        host_key_fingerprint: None,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDomainInput {
    host: String,
    #[serde(default)]
    https: bool,
    #[serde(default = "default_port")]
    port: Option<i32>,
    #[serde(default)]
    custom_entrypoint: Option<String>,
    #[serde(default = "default_path")]
    path: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    domain_type: Option<String>,
    #[serde(default)]
    compose_id: Option<String>,
    #[serde(default)]
    custom_cert_resolver: Option<String>,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    preview_deployment_id: Option<String>,
    #[serde(default)]
    certificate_type: Option<String>,
    #[serde(default = "default_path")]
    internal_path: Option<String>,
    #[serde(default)]
    strip_path: bool,
    #[serde(default)]
    middlewares: Option<Vec<String>>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_port() -> Option<i32> {
    Some(3000)
}
fn default_path() -> Option<String> {
    Some("/".to_owned())
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDomainInput {
    domain_id: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    https: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    port: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    custom_entrypoint: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    service_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    custom_cert_resolver: Option<Option<String>>,
    #[serde(default)]
    certificate_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    internal_path: Option<Option<String>>,
    #[serde(default)]
    strip_path: Option<bool>,
    #[serde(default)]
    middlewares: Option<Vec<String>>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomainIdInput {
    domain_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppIdInput {
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposeIdInput {
    compose_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenerateDomainInput {
    app_name: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    server_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidateDomainInput {
    domain: String,
    #[serde(default)]
    server_id: Option<String>,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. domain.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("domain.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: CreateDomainInput = parse_input(input)?;

                if parsed.application_id.is_none()
                    && parsed.compose_id.is_none()
                    && parsed.preview_deployment_id.is_none()
                {
                    return Err(TrpcError::bad_request("A target service is required"));
                }

                // Validate all Traefik-rule inputs BEFORE any DB write or YAML sync.
                let host = validate_domain_host(&parsed.host)?;
                let path = match parsed.path.as_deref() {
                    Some(p) if !p.is_empty() => Some(validate_domain_path(p, "path")?),
                    _ => Some("/".to_owned()),
                };
                let internal_path = match parsed.internal_path.as_deref() {
                    Some(p) if !p.is_empty() => Some(validate_domain_path(p, "internalPath")?),
                    _ => Some("/".to_owned()),
                };
                let port = match parsed.port {
                    Some(p) => Some(validate_port(p)?),
                    None => Some(3000),
                };
                let cert_type = validate_cert_type(
                    parsed.certificate_type.as_deref().unwrap_or("none"),
                )?;
                let domain_type = match parsed.domain_type.as_deref() {
                    Some(dt) => validate_domain_type(dt)?,
                    None if parsed.compose_id.is_some() => "compose",
                    None if parsed.preview_deployment_id.is_some() => "preview",
                    None => "application",
                };
                let service_name = match parsed.service_name.as_deref() {
                    Some(s) => Some(validate_ident_opt(s, "serviceName")?),
                    None => None,
                };
                let custom_cert_resolver = match parsed.custom_cert_resolver.as_deref() {
                    Some(r) => Some(validate_ident_opt(r, "customCertResolver")?),
                    None => None,
                };
                let middlewares =
                    validate_middleware_list(parsed.middlewares.as_deref().unwrap_or(&[]))?;

                let mut sync_app: Option<(String, String, Option<String>)> = None;

                if let Some(ref cmp_id) = parsed.compose_id {
                    check_compose_access(&svc, &org_id, &perms, cmp_id, "domain", "create").await?;
                }
                if let Some(ref app_id) = parsed.application_id {
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, app_id, "create").await?;
                    sync_app = Some((app_ctx.application_id, app_ctx.app_name, app_ctx.server_id));
                }
                if let Some(ref prev_id) = parsed.preview_deployment_id {
                    let (prev_app_id, prev_app_name) = resolve_preview_app_id(&svc, prev_id).await?;
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, &prev_app_id, "create")
                            .await?;
                    sync_app = Some((app_ctx.application_id, prev_app_name, app_ctx.server_id));
                }

                let domain_id = generate_id();
                let created_at = Utc::now().to_rfc3339();
                let sql = format!(
                    r#"
                    INSERT INTO "domain" (
                        "domainId", "host", "https", "port", "customEntrypoint", "path",
                        "serviceName", "domainType", "createdAt", "composeId",
                        "customCertResolver", "applicationId", "previewDeploymentId",
                        "certificateType", "internalPath", "stripPath", "middlewares",
                        "forwardAuthEnabled", "enabled"
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, $6,
                        $7, $8::"domainType", $9, $10,
                        $11, $12, $13,
                        $14::"certificateType", $15, $16, $17,
                        false, $18
                    )
                    RETURNING {DOMAIN_COLS}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&domain_id)
                    .bind(&host)
                    .bind(parsed.https)
                    .bind(port)
                    .bind(&parsed.custom_entrypoint)
                    .bind(&path)
                    .bind(&service_name)
                    .bind(domain_type)
                    .bind(&created_at)
                    .bind(&parsed.compose_id)
                    .bind(&custom_cert_resolver)
                    .bind(&parsed.application_id)
                    .bind(&parsed.preview_deployment_id)
                    .bind(cert_type)
                    .bind(&internal_path)
                    .bind(parsed.strip_path)
                    .bind(&middlewares)
                    .bind(parsed.enabled)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                if let Some((app_id, app_name, server_id)) = sync_app {
                    sync_app_traefik_yaml(&svc, &app_id, &app_name, server_id.as_deref()).await;
                }

                let mut out = domain_row_to_json(&row);
                out["certificateConflicts"] = Value::Array(Vec::new());
                Ok(out)
            }
        });
    }

    // 2. domain.byApplicationId
    {
        let svc = Arc::clone(&services);
        router.register_query("domain.byApplicationId", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: AppIdInput = parse_input(input)?;
                check_application_access(&svc, &org_id, &perms, &parsed.application_id, "read")
                    .await?;

                let sql = format!(
                    r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "applicationId" = $1 ORDER BY "createdAt" ASC"#
                );
                let rows = sqlx::query(&sql)
                    .bind(&parsed.application_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(Value::Array(rows.iter().map(domain_row_to_json).collect()))
            }
        });
    }

    // 3. domain.byComposeId
    {
        let svc = Arc::clone(&services);
        router.register_query("domain.byComposeId", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ComposeIdInput = parse_input(input)?;
                check_compose_access(&svc, &org_id, &perms, &parsed.compose_id, "domain", "read")
                    .await?;

                let sql = format!(
                    r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "composeId" = $1 ORDER BY "createdAt" ASC"#
                );
                let rows = sqlx::query(&sql)
                    .bind(&parsed.compose_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(Value::Array(rows.iter().map(domain_row_to_json).collect()))
            }
        });
    }

    // 4. domain.generateDomain
    {
        let svc = Arc::clone(&services);
        router.register_mutation("domain.generateDomain", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "domain", "create")?;
                let parsed: GenerateDomainInput = parse_input(input)?;

                let ip = if let Some(sid) = parsed
                    .server_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let (srv_ip, _) = load_server_in_org(&svc, &org_id, &perms, sid).await?;
                    srv_ip
                } else {
                    sqlx::query_scalar::<_, Option<String>>(
                        r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                    )
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "127.0.0.1".to_owned())
                };

                let sanitized: String = parsed
                    .app_name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                let slug = if sanitized.is_empty() { "app" } else { sanitized.as_str() };
                let rand_suffix: String = (0..6)
                    .map(|_| {
                        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
                        let idx = rand::thread_rng().gen_range(0..CHARS.len());
                        CHARS[idx] as char
                    })
                    .collect();
                let ip_dashed = ip.replace('.', "-");
                Ok(Value::String(format!("{slug}-{rand_suffix}-{ip_dashed}.traefik.me")))
            }
        });
    }

    // 5. domain.restriction
    {
        let svc = Arc::clone(&services);
        router.register_query("domain.restriction", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                Ok(Value::Null)
            }
        });
    }

    // 6. domain.canGenerateTraefikMeDomains
    {
        let svc = Arc::clone(&services);
        router.register_query("domain.canGenerateTraefikMeDomains", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "domain", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;

                if !parsed.server_id.is_empty() {
                    let (ip, _) =
                        load_server_in_org(&svc, &org_id, &perms, &parsed.server_id).await?;
                    return Ok(Value::String(ip));
                }

                let server_ip = sqlx::query_scalar::<_, Option<String>>(
                    r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .flatten()
                .unwrap_or_default();
                Ok(Value::String(server_ip))
            }
        });
    }

    // 7. domain.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("domain.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateDomainInput = parse_input(input)?;

                let sql = format!(r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "domainId" = $1 LIMIT 1"#);
                let existing = sqlx::query(&sql)
                    .bind(&parsed.domain_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Domain not found"));
                };

                let app_id: Option<String> = existing.get("applicationId");
                let cmp_id: Option<String> = existing.get("composeId");
                let prev_id: Option<String> = existing.get("previewDeploymentId");
                let mut sync_app: Option<(String, String, Option<String>)> = None;

                if let Some(ref aid) = app_id {
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, aid, "create").await?;
                    sync_app = Some((app_ctx.application_id, app_ctx.app_name, app_ctx.server_id));
                } else if let Some(ref cid) = cmp_id {
                    check_compose_access(&svc, &org_id, &perms, cid, "domain", "create").await?;
                } else if let Some(ref pid) = prev_id {
                    let (prev_app_id, prev_app_name) = resolve_preview_app_id(&svc, pid).await?;
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, &prev_app_id, "create")
                            .await?;
                    sync_app = Some((app_ctx.application_id, prev_app_name, app_ctx.server_id));
                }

                // Validate all updated fields before DB write.
                let next_host = match parsed.host.as_deref() {
                    Some(h) => Some(validate_domain_host(h)?),
                    None => None,
                };
                let next_path = match parsed.path {
                    Some(Some(ref p)) if !p.is_empty() => Some(Some(validate_domain_path(p, "path")?)),
                    Some(other) => Some(other),
                    None => None,
                };
                let next_internal = match parsed.internal_path {
                    Some(Some(ref p)) if !p.is_empty() => {
                        Some(Some(validate_domain_path(p, "internalPath")?))
                    }
                    Some(other) => Some(other),
                    None => None,
                };
                let next_port = match parsed.port {
                    Some(Some(p)) => Some(Some(validate_port(p)?)),
                    Some(other) => Some(other),
                    None => None,
                };
                let next_cert_type = match parsed.certificate_type.as_deref() {
                    Some(ct) => Some(validate_cert_type(ct)?),
                    None => None,
                };
                let next_service_name = match parsed.service_name {
                    Some(Some(ref s)) => Some(Some(validate_ident_opt(s, "serviceName")?)),
                    Some(other) => Some(other),
                    None => None,
                };
                let next_resolver = match parsed.custom_cert_resolver {
                    Some(Some(ref r)) => Some(Some(validate_ident_opt(r, "customCertResolver")?)),
                    Some(other) => Some(other),
                    None => None,
                };
                let next_middlewares = match parsed.middlewares.as_deref() {
                    Some(mws) => Some(validate_middleware_list(mws)?),
                    None => None,
                };

                let upd_port = next_port.is_some();
                let port_val = next_port.flatten();
                let upd_ep = parsed.custom_entrypoint.is_some();
                let ep_val = parsed.custom_entrypoint.flatten();
                let upd_path = next_path.is_some();
                let path_val = next_path.flatten();
                let upd_sn = next_service_name.is_some();
                let sn_val = next_service_name.flatten();
                let upd_res = next_resolver.is_some();
                let res_val = next_resolver.flatten();
                let upd_ip = next_internal.is_some();
                let ip_val = next_internal.flatten();

                let upd_sql = format!(
                    r#"
                    UPDATE "domain"
                    SET
                        "host" = COALESCE($1, "host"),
                        "https" = COALESCE($2, "https"),
                        "port" = CASE WHEN $3 THEN $4 ELSE "port" END,
                        "customEntrypoint" = CASE WHEN $5 THEN $6 ELSE "customEntrypoint" END,
                        "path" = CASE WHEN $7 THEN $8 ELSE "path" END,
                        "serviceName" = CASE WHEN $9 THEN $10 ELSE "serviceName" END,
                        "customCertResolver" = CASE WHEN $11 THEN $12 ELSE "customCertResolver" END,
                        "certificateType" = COALESCE($13::"certificateType", "certificateType"),
                        "internalPath" = CASE WHEN $14 THEN $15 ELSE "internalPath" END,
                        "stripPath" = COALESCE($16, "stripPath"),
                        "middlewares" = COALESCE($17, "middlewares"),
                        "enabled" = COALESCE($18, "enabled"),
                        "forwardAuthEnabled" = false
                    WHERE "domainId" = $19
                    RETURNING {DOMAIN_COLS}
                    "#
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(&next_host)
                    .bind(parsed.https)
                    .bind(upd_port)
                    .bind(port_val)
                    .bind(upd_ep)
                    .bind(ep_val)
                    .bind(upd_path)
                    .bind(path_val)
                    .bind(upd_sn)
                    .bind(sn_val)
                    .bind(upd_res)
                    .bind(res_val)
                    .bind(next_cert_type)
                    .bind(upd_ip)
                    .bind(ip_val)
                    .bind(parsed.strip_path)
                    .bind(&next_middlewares)
                    .bind(parsed.enabled)
                    .bind(&parsed.domain_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                if let Some((aid, aname, sid)) = sync_app {
                    sync_app_traefik_yaml(&svc, &aid, &aname, sid.as_deref()).await;
                }

                let mut out = domain_row_to_json(&updated);
                out["certificateConflicts"] = Value::Array(Vec::new());
                Ok(out)
            }
        });
    }

    // 8. domain.toggleEnable
    {
        let svc = Arc::clone(&services);
        router.register_mutation("domain.toggleEnable", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DomainIdInput = parse_input(input)?;

                let sql = format!(r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "domainId" = $1 LIMIT 1"#);
                let existing = sqlx::query(&sql)
                    .bind(&parsed.domain_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Domain not found"));
                };

                let app_id: Option<String> = existing.get("applicationId");
                let cmp_id: Option<String> = existing.get("composeId");
                let prev_id: Option<String> = existing.get("previewDeploymentId");
                let mut sync_app: Option<(String, String, Option<String>)> = None;

                if let Some(ref aid) = app_id {
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, aid, "create").await?;
                    sync_app = Some((app_ctx.application_id, app_ctx.app_name, app_ctx.server_id));
                } else if let Some(ref cid) = cmp_id {
                    check_compose_access(&svc, &org_id, &perms, cid, "domain", "create").await?;
                } else if let Some(ref pid) = prev_id {
                    let (prev_app_id, prev_app_name) = resolve_preview_app_id(&svc, pid).await?;
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, &prev_app_id, "create")
                            .await?;
                    sync_app = Some((app_ctx.application_id, prev_app_name, app_ctx.server_id));
                }

                let upd_sql = format!(
                    r#"UPDATE "domain" SET "enabled" = NOT "enabled" WHERE "domainId" = $1 RETURNING {DOMAIN_COLS}"#
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(&parsed.domain_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                if let Some((aid, aname, sid)) = sync_app {
                    sync_app_traefik_yaml(&svc, &aid, &aname, sid.as_deref()).await;
                }

                let mut out = domain_row_to_json(&updated);
                out["requiresRedeploy"] =
                    Value::Bool(updated.get::<Option<String>, _>("domainType").as_deref() == Some("compose"));
                Ok(out)
            }
        });
    }

    // 9. domain.one
    {
        let svc = Arc::clone(&services);
        router.register_query("domain.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DomainIdInput = parse_input(input)?;

                let sql = format!(r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "domainId" = $1 LIMIT 1"#);
                let row = sqlx::query(&sql)
                    .bind(&parsed.domain_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Domain not found"));
                };

                let app_id: Option<String> = row.get("applicationId");
                let cmp_id: Option<String> = row.get("composeId");
                let prev_id: Option<String> = row.get("previewDeploymentId");

                if let Some(ref aid) = app_id {
                    check_application_access(&svc, &org_id, &perms, aid, "read").await?;
                } else if let Some(ref cid) = cmp_id {
                    check_compose_access(&svc, &org_id, &perms, cid, "domain", "read").await?;
                } else if let Some(ref pid) = prev_id {
                    let (prev_app_id, _) = resolve_preview_app_id(&svc, pid).await?;
                    check_application_access(&svc, &org_id, &perms, &prev_app_id, "read").await?;
                }

                Ok(domain_row_to_json(&row))
            }
        });
    }

    // 10. domain.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("domain.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DomainIdInput = parse_input(input)?;

                let sql = format!(r#"SELECT {DOMAIN_COLS} FROM "domain" WHERE "domainId" = $1 LIMIT 1"#);
                let existing = sqlx::query(&sql)
                    .bind(&parsed.domain_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Domain not found"));
                };

                let app_id: Option<String> = existing.get("applicationId");
                let cmp_id: Option<String> = existing.get("composeId");
                let prev_id: Option<String> = existing.get("previewDeploymentId");
                let mut sync_app: Option<(String, String, Option<String>)> = None;

                if let Some(ref aid) = app_id {
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, aid, "delete").await?;
                    sync_app = Some((app_ctx.application_id, app_ctx.app_name, app_ctx.server_id));
                } else if let Some(ref cid) = cmp_id {
                    check_compose_access(&svc, &org_id, &perms, cid, "domain", "delete").await?;
                } else if let Some(ref pid) = prev_id {
                    let (prev_app_id, prev_app_name) = resolve_preview_app_id(&svc, pid).await?;
                    let app_ctx =
                        check_application_access(&svc, &org_id, &perms, &prev_app_id, "delete")
                            .await?;
                    sync_app = Some((app_ctx.application_id, prev_app_name, app_ctx.server_id));
                }

                let del_sql = format!(
                    r#"DELETE FROM "domain" WHERE "domainId" = $1 RETURNING {DOMAIN_COLS}"#
                );
                let deleted = sqlx::query(&del_sql)
                    .bind(&parsed.domain_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                if let Some((aid, aname, sid)) = sync_app {
                    sync_app_traefik_yaml(&svc, &aid, &aname, sid.as_deref()).await;
                }

                Ok(domain_row_to_json(&deleted))
            }
        });
    }

    // 11. domain.validateDomain
    {
        let svc = Arc::clone(&services);
        router.register_mutation("domain.validateDomain", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "domain", "read")?;
                let parsed: ValidateDomainInput = parse_input(input)?;
                let host = validate_domain_host(&parsed.domain)?;

                let expected_ip = if let Some(ref sid) = parsed.server_id {
                    let (ip, _) = load_server_in_org(&svc, &org_id, &perms, sid).await?;
                    Some(ip)
                } else {
                    sqlx::query_scalar::<_, Option<String>>(
                        r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                    )
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .flatten()
                    .filter(|s| !s.is_empty())
                };

                let result = match tokio::net::lookup_host((host.as_str(), 80u16)).await {
                    Ok(addrs) => {
                        let resolved: Vec<String> =
                            addrs.map(|a| a.ip().to_string()).collect();
                        let matched = expected_ip
                            .as_deref()
                            .map(|exp| resolved.iter().any(|r| r == exp))
                            .unwrap_or(!resolved.is_empty());
                        Ok(json!({
                            "isValid": matched,
                            "resolvedIp": resolved.first().cloned(),
                            "error": if matched { Value::Null } else { json!("Domain does not point to the expected server IP") },
                        }))
                    }
                    Err(err) => Ok(json!({
                        "isValid": false,
                        "resolvedIp": Value::Null,
                        "error": err.to_string(),
                    })),
                };
                result
            }
        });
    }
}
