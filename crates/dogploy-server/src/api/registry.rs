//! Port of upstream `registry` tRPC router (7 procedures).
//!
//! Security invariants:
//! - `registry.password` is encrypted with `FieldCipher` (`enc:v1:`) on write.
//! - `password` (neither plaintext nor ciphertext) is NEVER returned by `all`,
//!   `one`, `create`, or `remove`, and is redacted from error messages.
//! - `registryUrl` is strictly validated against hostname[:port] and blocked
//!   from cloud metadata, unspecified, and link-local addresses (while allowing
//!   RFC1918/LAN, loopback, and Tailscale `100.64.0.0/10`).
//! - `docker login` uses `--password-stdin` (no passwords in shell command lines
//!   or argv) and `shell_quote` for remote SSH arguments.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_auth::{can_access_server, MemberPermissions};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use tokio::net::lookup_host;
use tokio::process::Command;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};

const DOCKER_LOGIN_TIMEOUT: Duration = Duration::from_secs(30);

const REGISTRY_COLS_NO_PASSWORD: &str = r#"
    "registryId", "registryName", "imagePrefix", "username",
    "registryUrl", "createdAt", "selfHosted"::text AS registry_type, "organizationId"
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRegistryInput {
    registry_name: String,
    username: String,
    password: String,
    registry_url: String,
    #[serde(default = "default_cloud_type")]
    registry_type: String,
    #[serde(default)]
    image_prefix: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistryIdInput {
    registry_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRegistryInput {
    registry_id: String,
    #[serde(default)]
    registry_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    registry_url: Option<String>,
    #[serde(default)]
    registry_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    image_prefix: Option<Option<String>>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestRegistryInput {
    #[allow(dead_code)]
    #[serde(default)]
    registry_name: Option<String>,
    username: String,
    password: String,
    registry_url: String,
    #[serde(default = "default_cloud_type")]
    registry_type: String,
    #[allow(dead_code)]
    #[serde(default)]
    image_prefix: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestRegistryByIdInput {
    registry_id: String,
    #[serde(default)]
    server_id: Option<String>,
}

fn default_cloud_type() -> String {
    "cloud".to_owned()
}

fn registry_row_to_json(row: &PgRow) -> Value {
    json!({
        "registryId": row.get::<String, _>("registryId"),
        "registryName": row.get::<String, _>("registryName"),
        "imagePrefix": row.get::<Option<String>, _>("imagePrefix"),
        "username": row.get::<String, _>("username"),
        "registryUrl": row.get::<String, _>("registryUrl"),
        "createdAt": row.get::<String, _>("createdAt"),
        "registryType": row.get::<String, _>("registry_type"),
        "organizationId": row.get::<String, _>("organizationId"),
    })
}

fn sanitize_registry_error(message: &str, password: &str) -> String {
    let mut sanitized = if !password.is_empty() {
        message.replace(password, "***")
    } else {
        message.to_owned()
    };
    if let Some(pos) = sanitized.find("enc:v1:") {
        sanitized.truncate(pos);
        sanitized.push_str("[REDACTED]");
    }
    sanitized
}

/// Validates upstream `registryUrlSchema`: empty string (Docker Hub) or `hostname[:port]`.
fn validate_registry_url(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(TrpcError::bad_request(
            "Registry URL must be a valid hostname or hostname:port (e.g. registry.example.com or localhost:5000)",
        ));
    }

    let (host, port_str) = match raw.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        Some(_) => {
            return Err(TrpcError::bad_request(
                "Registry URL must be a valid hostname or hostname:port (e.g. registry.example.com or localhost:5000)",
            ));
        }
        None => (raw, None),
    };

    if let Some(p) = port_str {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TrpcError::bad_request(
                "Registry URL must be a valid hostname or hostname:port (e.g. registry.example.com or localhost:5000)",
            ));
        }
        let port: u32 = p.parse().unwrap_or(0);
        if port == 0 || port > 65535 {
            return Err(TrpcError::bad_request("Registry URL port must be between 1 and 65535"));
        }
    }

    let bytes = host.as_bytes();
    let valid_host = !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_host {
        return Err(TrpcError::bad_request(
            "Registry URL must be a valid hostname or hostname:port (e.g. registry.example.com or localhost:5000)",
        ));
    }

    Ok(raw.to_owned())
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_link_local()
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if ip.is_unspecified() {
        return true;
    }
    let seg0 = ip.segments()[0];
    // fe80::/10 link-local
    if (seg0 & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS IMDSv2 IPv6 endpoint fd00:ec2::254
    ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Blocks cloud metadata endpoints, link-local ranges, and unspecified addresses
/// while explicitly allowing RFC1918/LAN, loopback (`localhost:5000`), and Tailscale `100.64.0.0/10`.
async fn check_ssrf_registry_host(registry_url: &str) -> Result<(), TrpcError> {
    if registry_url.is_empty() {
        return Ok(());
    }

    let (host_raw, port) = match registry_url.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().unwrap_or(443)),
        _ => (registry_url, 443),
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();

    if matches!(
        host.as_str(),
        "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) {
        return Err(TrpcError::bad_request("Registry URL target is blocked"));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(TrpcError::bad_request("Registry URL target is blocked"));
        }
        return Ok(());
    }

    if let Ok(addrs) = lookup_host((host.as_str(), port)).await {
        for addr in addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(TrpcError::bad_request("Registry URL target is blocked"));
            }
        }
    }

    Ok(())
}

fn normalize_server_id(server_id: Option<&str>) -> Option<&str> {
    server_id.filter(|s| !s.is_empty() && *s != "none")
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
    let port = u16::try_from(port_i32)
        .map_err(|_| TrpcError::bad_request("Invalid server SSH port"))?;

    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

async fn docker_login(
    services: &AppServices,
    perms: &MemberPermissions,
    registry_url: &str,
    username: &str,
    password: &str,
    server_id: Option<&str>,
) -> Result<(), TrpcError> {
    if username.contains('\0') || password.contains('\0') {
        return Err(TrpcError::bad_request("Credentials must not contain NUL bytes"));
    }

    let validated_url = validate_registry_url(registry_url)?;
    check_ssrf_registry_host(&validated_url).await?;

    if let Some(sid) = normalize_server_id(server_id) {
        let target = load_authorized_ssh_target(services, perms, sid).await?;
        let quoted_user = shell_quote(username)
            .map_err(|_| TrpcError::bad_request("Invalid registry username"))?;
        let command = if validated_url.is_empty() {
            format!("docker login --username {quoted_user} --password-stdin")
        } else {
            let quoted_url = shell_quote(&validated_url)
                .map_err(|_| TrpcError::bad_request("Invalid registry URL"))?;
            format!("docker login {quoted_url} --username {quoted_user} --password-stdin")
        };
        let output = services
            .ssh
            .exec_with_stdin(&target, &command, password.as_bytes())
            .await
            .map_err(|err| {
                TrpcError::bad_request(sanitize_registry_error(&err.to_string(), password))
            })?;
        if output.exit_code != 0 {
            let msg = format!(
                "Registry login failed (exit {}): {}",
                output.exit_code,
                output.stderr.trim()
            );
            return Err(TrpcError::bad_request(sanitize_registry_error(&msg, password)));
        }
        return Ok(());
    }

    if services.docker.is_none() {
        return Err(TrpcError::bad_request(
            "Docker daemon is unavailable on this host",
        ));
    }

    let mut args = vec!["login"];
    if !validated_url.is_empty() {
        args.push(&validated_url);
    }
    args.extend(["--username", username, "--password-stdin"]);

    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            TrpcError::bad_request(sanitize_registry_error(
                &format!("Failed to start docker login: {err}"),
                password,
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(password.as_bytes())
            .await
            .map_err(|err| {
                TrpcError::bad_request(sanitize_registry_error(
                    &format!("Failed to pass registry credentials: {err}"),
                    password,
                ))
            })?;
        drop(stdin);
    }

    let output = tokio::time::timeout(DOCKER_LOGIN_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| TrpcError::bad_request("Registry login timed out"))?
        .map_err(|err| {
            TrpcError::bad_request(sanitize_registry_error(
                &format!("Failed to wait for docker login: {err}"),
                password,
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = format!("Registry login failed: {}", stderr.trim());
        return Err(TrpcError::bad_request(sanitize_registry_error(&msg, password)));
    }

    Ok(())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. registry.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("registry.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: CreateRegistryInput = parse_input(input)?;

                let registry_name = parsed.registry_name.trim().to_owned();
                let username = parsed.username.trim().to_owned();
                if registry_name.is_empty() || username.is_empty() || parsed.password.is_empty() {
                    return Err(TrpcError::bad_request(
                        "Registry name, username, and password are required",
                    ));
                }
                if parsed.registry_type != "cloud" {
                    return Err(TrpcError::bad_request("Only cloud registries are supported"));
                }

                let registry_url = validate_registry_url(&parsed.registry_url)?;
                check_ssrf_registry_host(&registry_url).await?;

                let encrypted_pw = svc
                    .cipher
                    .encrypt(&parsed.password)
                    .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to encrypt registry credentials"))?;

                let registry_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let row = sqlx::query(&format!(
                    r#"
                    INSERT INTO "registry" (
                        "registryId", "registryName", "imagePrefix", "username",
                        "password", "registryUrl", "createdAt", "selfHosted", "organizationId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8::"RegistryType", $9)
                    RETURNING {REGISTRY_COLS_NO_PASSWORD}
                    "#
                ))
                .bind(&registry_id)
                .bind(&registry_name)
                .bind(&parsed.image_prefix)
                .bind(&username)
                .bind(&encrypted_pw)
                .bind(&registry_url)
                .bind(&created_at)
                .bind(&parsed.registry_type)
                .bind(&org_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let has_remote = normalize_server_id(parsed.server_id.as_deref()).is_some();
                if has_remote || svc.docker.is_some() {
                    docker_login(
                        &svc,
                        &perms,
                        &registry_url,
                        &username,
                        &parsed.password,
                        parsed.server_id.as_deref(),
                    )
                    .await?;
                }

                tx.commit().await.map_err(map_db_err)?;
                Ok(registry_row_to_json(&row))
            }
        });
    }

    // 2. registry.all
    {
        let svc = Arc::clone(&services);
        router.register_query("registry.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "read")?;

                let rows = sqlx::query(&format!(
                    r#"
                    SELECT {REGISTRY_COLS_NO_PASSWORD}
                    FROM "registry"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" ASC
                    "#
                ))
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Array(rows.iter().map(registry_row_to_json).collect()))
            }
        });
    }

    // 3. registry.one
    {
        let svc = Arc::clone(&services);
        router.register_query("registry.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "read")?;
                let parsed: RegistryIdInput = parse_input(input)?;

                let row = sqlx::query(&format!(
                    r#"
                    SELECT {REGISTRY_COLS_NO_PASSWORD}
                    FROM "registry"
                    WHERE "registryId" = $1
                    LIMIT 1
                    "#
                ))
                .bind(&parsed.registry_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Registry not found"));
                };

                if row.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this registry",
                    ));
                }

                Ok(registry_row_to_json(&row))
            }
        });
    }

    // 4. registry.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("registry.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: UpdateRegistryInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "organizationId", "username", "password", "registryUrl", "selfHosted"::text AS registry_type
                    FROM "registry"
                    WHERE "registryId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.registry_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Registry not found"));
                };

                if existing.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to update this registry",
                    ));
                }

                let next_name = parsed
                    .registry_name
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_owned);
                if next_name.as_deref() == Some("") {
                    return Err(TrpcError::bad_request("Registry name must not be empty"));
                }

                let next_username = parsed
                    .username
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_owned);
                if next_username.as_deref() == Some("") {
                    return Err(TrpcError::bad_request("Username must not be empty"));
                }

                let next_url = if let Some(ref raw_url) = parsed.registry_url {
                    let u = validate_registry_url(raw_url)?;
                    check_ssrf_registry_host(&u).await?;
                    Some(u)
                } else {
                    None
                };

                if let Some(ref rt) = parsed.registry_type {
                    if rt != "cloud" {
                        return Err(TrpcError::bad_request("Only cloud registries are supported"));
                    }
                }

                let new_plaintext_pw = parsed.password.filter(|p| !p.is_empty());
                let encrypted_pw = match new_plaintext_pw {
                    Some(ref pw) => Some(svc.cipher.encrypt(pw).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to encrypt registry credentials",
                        )
                    })?),
                    None => None,
                };

                let update_image_prefix = parsed.image_prefix.is_some();
                let image_prefix_val = parsed.image_prefix.flatten();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                sqlx::query(
                    r#"
                    UPDATE "registry"
                    SET
                        "registryName" = COALESCE($1, "registryName"),
                        "username" = COALESCE($2, "username"),
                        "password" = COALESCE($3, "password"),
                        "registryUrl" = COALESCE($4, "registryUrl"),
                        "selfHosted" = COALESCE($5::"RegistryType", "selfHosted"),
                        "imagePrefix" = CASE WHEN $6 THEN $7 ELSE "imagePrefix" END
                    WHERE "registryId" = $8 AND "organizationId" = $9
                    "#,
                )
                .bind(&next_name)
                .bind(&next_username)
                .bind(&encrypted_pw)
                .bind(&next_url)
                .bind(&parsed.registry_type)
                .bind(update_image_prefix)
                .bind(image_prefix_val)
                .bind(&parsed.registry_id)
                .bind(&org_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let has_remote = normalize_server_id(parsed.server_id.as_deref()).is_some();
                if has_remote || svc.docker.is_some() {
                    let effective_url = next_url
                        .unwrap_or_else(|| existing.get::<String, _>("registryUrl"));
                    let effective_user = next_username
                        .unwrap_or_else(|| existing.get::<String, _>("username"));
                    let effective_pw = match new_plaintext_pw {
                        Some(pw) => pw,
                        None => svc
                            .cipher
                            .decrypt(&existing.get::<String, _>("password"))
                            .map_err(|_| {
                                TrpcError::bad_request("Failed to decrypt stored registry password")
                            })?,
                    };
                    docker_login(
                        &svc,
                        &perms,
                        &effective_url,
                        &effective_user,
                        &effective_pw,
                        parsed.server_id.as_deref(),
                    )
                    .await?;
                }

                tx.commit().await.map_err(map_db_err)?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 5. registry.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("registry.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "delete")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: RegistryIdInput = parse_input(input)?;

                let existing_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organizationId" FROM "registry" WHERE "registryId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.registry_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing_org) = existing_org else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Registry not found"));
                };

                if existing_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to delete this registry",
                    ));
                }

                let row = sqlx::query(&format!(
                    r#"
                    DELETE FROM "registry"
                    WHERE "registryId" = $1 AND "organizationId" = $2
                    RETURNING {REGISTRY_COLS_NO_PASSWORD}
                    "#
                ))
                .bind(&parsed.registry_id)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if svc.docker.is_some() {
                    let url: String = row.get("registryUrl");
                    if validate_registry_url(&url).is_ok() {
                        let mut args = vec!["logout"];
                        if !url.is_empty() {
                            args.push(&url);
                        }
                        let _ = Command::new("docker")
                            .args(args)
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .await;
                    }
                }

                Ok(registry_row_to_json(&row))
            }
        });
    }

    // 6. registry.testRegistry
    {
        let svc = Arc::clone(&services);
        router.register_mutation("registry.testRegistry", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "read")?;
                let parsed: TestRegistryInput = parse_input(input)?;

                let username = parsed.username.trim().to_owned();
                if username.is_empty() || parsed.password.is_empty() {
                    return Err(TrpcError::bad_request("Username and password are required"));
                }
                if parsed.registry_type != "cloud" {
                    return Err(TrpcError::bad_request("Only cloud registries are supported"));
                }

                docker_login(
                    &svc,
                    &perms,
                    &parsed.registry_url,
                    &username,
                    &parsed.password,
                    parsed.server_id.as_deref(),
                )
                .await?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 7. registry.testRegistryById
    {
        let svc = Arc::clone(&services);
        router.register_mutation("registry.testRegistryById", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "registry", "read")?;
                let parsed: TestRegistryByIdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"
                    SELECT "organizationId", "registryUrl", "username", "password"
                    FROM "registry"
                    WHERE "registryId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.registry_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Registry not found"));
                };

                if row.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to test this registry",
                    ));
                }

                let encrypted_pw: String = row.get("password");
                let password = svc.cipher.decrypt(&encrypted_pw).map_err(|_| {
                    TrpcError::bad_request("Failed to decrypt stored registry credentials")
                })?;

                let registry_url: String = row.get("registryUrl");
                let username: String = row.get("username");

                docker_login(
                    &svc,
                    &perms,
                    &registry_url,
                    &username,
                    &password,
                    parsed.server_id.as_deref(),
                )
                .await?;

                Ok(Value::Bool(true))
            }
        });
    }
}
