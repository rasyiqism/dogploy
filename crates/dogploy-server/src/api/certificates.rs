//! Port of upstream `certificates` tRPC router (5 procedures).
//!
//! Security invariants:
//! - `certificate.privateKey` is encrypted with `FieldCipher` (`enc:v1:`) on
//!   `create` and `update`.
//! - `privateKey` (neither plaintext nor ciphertext) is NEVER selected or
//!   returned by `all`, `one`, `create`, `update`, or `remove`.
//! - `name` and `certificatePath` are strictly validated to prevent path
//!   traversal, leading-dash option injection, and NUL/control bytes.
//! - Certificate directory paths are verified to stay strictly within
//!   `BasePaths::certificates_path()` before any filesystem write or delete.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dogploy_auth::can_access_server;
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    generate_id, map_db_err, parse_input, require_org_ctx, require_permission, AppServices,
};

const CERT_COLS_NO_KEY: &str = r#"
    "certificateId", "name", "certificateData", "certificatePath", "organizationId", "serverId"
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateCertificateInput {
    name: String,
    certificate_data: String,
    private_key: String,
    #[serde(default)]
    certificate_path: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertificateIdInput {
    certificate_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateCertificateInput {
    certificate_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    certificate_data: Option<String>,
    #[serde(default)]
    private_key: Option<String>,
}

fn validate_cert_name(raw: &str, field: &str) -> Result<String, TrpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request(format!("{field} must not be empty")));
    }
    if trimmed.len() > 128 {
        return Err(TrpcError::bad_request(format!("{field} is too long")));
    }
    if trimmed.starts_with('-') {
        return Err(TrpcError::bad_request(format!("{field} must not start with '-'")));
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(TrpcError::bad_request(format!(
            "{field} must not contain path separators or traversal segments"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c == '\0' || c.is_control())
    {
        return Err(TrpcError::bad_request(format!(
            "{field} must not contain control characters or NUL bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_pem_field(raw: &str, field: &str) -> Result<String, TrpcError> {
    if raw.trim().is_empty() {
        return Err(TrpcError::bad_request(format!("{field} must not be empty")));
    }
    if raw.contains('\0') {
        return Err(TrpcError::bad_request(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(raw.to_owned())
}

fn normalize_server_id(server_id: Option<&str>) -> Option<&str> {
    server_id.filter(|s| !s.is_empty() && *s != "none")
}

fn cert_row_to_json(row: &PgRow) -> Value {
    json!({
        "certificateId": row.get::<String, _>("certificateId"),
        "name": row.get::<String, _>("name"),
        "certificateData": row.get::<String, _>("certificateData"),
        "certificatePath": row.get::<String, _>("certificatePath"),
        "organizationId": row.get::<String, _>("organizationId"),
        "serverId": row.get::<Option<String>, _>("serverId"),
    })
}

fn resolve_cert_dir(base: &Path, cert_path: &str) -> Result<PathBuf, TrpcError> {
    let validated = validate_cert_name(cert_path, "certificatePath")?;
    let dir = base.join(&validated);
    if !dir.starts_with(base) || dir == base {
        return Err(TrpcError::bad_request("Invalid certificate path"));
    }
    Ok(dir)
}

fn write_local_cert_files(
    services: &AppServices,
    cert_path: &str,
    cert_data: &str,
    private_key_plaintext: &str,
) {
    let base = services.paths.certificates_path();
    let Ok(cert_dir) = resolve_cert_dir(&base, cert_path) else {
        tracing::warn!(cert_path = %cert_path, "refusing invalid certificate path");
        return;
    };
    if let Err(err) = std::fs::create_dir_all(&cert_dir) {
        tracing::warn!(error = %err, dir = %cert_dir.display(), "failed to create certificate directory");
        return;
    }

    let crt_path = cert_dir.join("chain.crt");
    let key_path = cert_dir.join("privkey.key");
    let cfg_path = cert_dir.join("certificate.yml");

    if let Err(err) = std::fs::write(&crt_path, cert_data.as_bytes()) {
        tracing::warn!(error = %err, path = %crt_path.display(), "failed to write chain.crt");
    }
    if let Err(err) = std::fs::write(&key_path, private_key_plaintext.as_bytes()) {
        tracing::warn!(error = %err, path = %key_path.display(), "failed to write privkey.key");
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    let traefik_cfg = json!({
        "tls": {
            "certificates": [{
                "certFile": crt_path.to_string_lossy(),
                "keyFile": key_path.to_string_lossy(),
            }]
        }
    });
    if let Ok(serialized) = serde_json::to_string_pretty(&traefik_cfg) {
        if let Err(err) = std::fs::write(&cfg_path, serialized) {
            tracing::warn!(error = %err, path = %cfg_path.display(), "failed to write certificate.yml");
        }
    }
}

fn remove_local_cert_files(services: &AppServices, cert_path: &str) {
    let base = services.paths.certificates_path();
    let Ok(cert_dir) = resolve_cert_dir(&base, cert_path) else {
        return;
    };
    if cert_dir.exists() {
        if let Err(err) = std::fs::remove_dir_all(&cert_dir) {
            tracing::warn!(error = %err, dir = %cert_dir.display(), "failed to remove certificate directory");
        }
    }
}

async fn check_server_access(
    services: &AppServices,
    org_id: &str,
    perms: &dogploy_auth::MemberPermissions,
    server_id: &str,
) -> Result<Option<SshTarget>, TrpcError> {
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
    if server_org_id != org_id || !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

    let encrypted_key: Option<String> = row.get("private_key");
    let Some(encrypted_key) = encrypted_key.filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    let Ok(private_key_pem) = services.cipher.decrypt(&encrypted_key) else {
        return Ok(None);
    };
    let port_i32: i32 = row.get("port");
    let Ok(port) = u16::try_from(port_i32) else {
        return Ok(None);
    };

    Ok(Some(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    }))
}

async fn sync_remote_cert_files(
    services: &AppServices,
    target: &SshTarget,
    cert_path: &str,
    cert_data: &str,
    private_key_plaintext: &str,
) {
    let base = Path::new("/etc/dokploy/traefik/dynamic/certificates");
    let Ok(cert_dir) = resolve_cert_dir(base, cert_path) else {
        return;
    };
    let crt_path = cert_dir.join("chain.crt");
    let key_path = cert_dir.join("privkey.key");
    let cfg_path = cert_dir.join("certificate.yml");
    let traefik_cfg = json!({
        "tls": {
            "certificates": [{
                "certFile": crt_path.to_string_lossy(),
                "keyFile": key_path.to_string_lossy(),
            }]
        }
    });
    let cfg_str = serde_json::to_string_pretty(&traefik_cfg).unwrap_or_default();

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let cert_b64 = STANDARD.encode(cert_data.as_bytes());
    let key_b64 = STANDARD.encode(private_key_plaintext.as_bytes());
    let cfg_b64 = STANDARD.encode(cfg_str.as_bytes());

    let (Ok(q_dir), Ok(q_crt), Ok(q_key), Ok(q_cfg)) = (
        shell_quote(&cert_dir.to_string_lossy()),
        shell_quote(&crt_path.to_string_lossy()),
        shell_quote(&key_path.to_string_lossy()),
        shell_quote(&cfg_path.to_string_lossy()),
    ) else {
        return;
    };

    let cmd = format!(
        "mkdir -p {q_dir} && printf '%s' {cert_b64} | base64 -d > {q_crt} && printf '%s' {key_b64} | base64 -d > {q_key} && chmod 600 {q_key} && printf '%s' {cfg_b64} | base64 -d > {q_cfg}"
    );
    if let Err(err) = services.ssh.exec(target, &cmd).await {
        tracing::warn!(error = %err, server_id = %target.server_id, "failed to sync remote certificate files");
    }
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. certificates.all
    {
        let svc = Arc::clone(&services);
        router.register_query("certificates.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "certificate", "read")?;

                let rows = sqlx::query(
                    r#"
                    SELECT
                        c."certificateId",
                        c."name",
                        c."certificateData",
                        c."certificatePath",
                        c."organizationId",
                        c."serverId",
                        s."name" AS server_name,
                        s."ipAddress" AS server_ip
                    FROM "certificate" c
                    LEFT JOIN "server" s ON s."serverId" = c."serverId"
                    WHERE c."organizationId" = $1
                    ORDER BY c."name" ASC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .iter()
                    .map(|row| {
                        let server_id: Option<String> = row.get("serverId");
                        let server = server_id.as_ref().map(|sid| {
                            json!({
                                "serverId": sid,
                                "name": row.get::<Option<String>, _>("server_name"),
                                "ipAddress": row.get::<Option<String>, _>("server_ip"),
                            })
                        });
                        json!({
                            "certificateId": row.get::<String, _>("certificateId"),
                            "name": row.get::<String, _>("name"),
                            "certificateData": row.get::<String, _>("certificateData"),
                            "certificatePath": row.get::<String, _>("certificatePath"),
                            "organizationId": row.get::<String, _>("organizationId"),
                            "serverId": server_id,
                            "server": server,
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 2. certificates.one
    {
        let svc = Arc::clone(&services);
        router.register_query("certificates.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "certificate", "read")?;
                let parsed: CertificateIdInput = parse_input(input)?;

                let row = sqlx::query(&format!(
                    r#"
                    SELECT {CERT_COLS_NO_KEY}
                    FROM "certificate"
                    WHERE "certificateId" = $1
                    LIMIT 1
                    "#
                ))
                .bind(&parsed.certificate_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Certificate not found",
                    ));
                };

                if row.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this certificate",
                    ));
                }

                Ok(cert_row_to_json(&row))
            }
        });
    }

    // 3. certificates.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("certificates.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "certificate", "create")?;
                let parsed: CreateCertificateInput = parse_input(input)?;

                let name = validate_cert_name(&parsed.name, "name")?;
                let cert_data = validate_pem_field(&parsed.certificate_data, "certificateData")?;
                let private_key = validate_pem_field(&parsed.private_key, "privateKey")?;
                let cert_path = match parsed.certificate_path.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => validate_cert_name(raw, "certificatePath")?,
                    _ => generate_id(),
                };

                let server_id = normalize_server_id(parsed.server_id.as_deref()).map(str::to_owned);
                let ssh_target = if let Some(ref sid) = server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?
                } else {
                    None
                };

                let encrypted_key = svc.cipher.encrypt(&private_key).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to encrypt certificate private key",
                    )
                })?;

                let cert_id = generate_id();
                let row = sqlx::query(&format!(
                    r#"
                    INSERT INTO "certificate" (
                        "certificateId", "name", "certificateData", "privateKey",
                        "certificatePath", "organizationId", "serverId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7)
                    RETURNING {CERT_COLS_NO_KEY}
                    "#
                ))
                .bind(&cert_id)
                .bind(&name)
                .bind(&cert_data)
                .bind(&encrypted_key)
                .bind(&cert_path)
                .bind(&org_id)
                .bind(&server_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(|err| {
                    if let Some(db_err) = err.as_database_error() {
                        if db_err.code().as_deref() == Some("23505") {
                            return TrpcError::new(
                                TrpcErrorCode::Conflict,
                                "A certificate with this path already exists",
                            );
                        }
                    }
                    map_db_err(err)
                })?;

                // Sync certificate files outside any DB transaction.
                if let Some(target) = ssh_target {
                    sync_remote_cert_files(&svc, &target, &cert_path, &cert_data, &private_key)
                        .await;
                } else if server_id.is_none() {
                    write_local_cert_files(&svc, &cert_path, &cert_data, &private_key);
                }

                let mut val = cert_row_to_json(&row);
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("certificateConflicts".to_owned(), json!([]));
                }
                Ok(val)
            }
        });
    }

    // 4. certificates.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("certificates.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "certificate", "update")?;
                let parsed: UpdateCertificateInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "organizationId", "certificatePath", "certificateData", "privateKey", "serverId"
                    FROM "certificate"
                    WHERE "certificateId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.certificate_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Certificate not found",
                    ));
                };

                if existing.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to update this certificate",
                    ));
                }

                let server_id: Option<String> = existing.get("serverId");
                let ssh_target = if let Some(ref sid) = server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?
                } else {
                    None
                };

                let next_name = match parsed.name.as_deref() {
                    Some(raw) => Some(validate_cert_name(raw, "name")?),
                    None => None,
                };
                let next_cert_data = match parsed.certificate_data.as_deref() {
                    Some(raw) => Some(validate_pem_field(raw, "certificateData")?),
                    None => None,
                };
                let next_private_key_plain = match parsed.private_key.as_deref() {
                    Some(raw) => Some(validate_pem_field(raw, "privateKey")?),
                    None => None,
                };
                let next_encrypted_key = match next_private_key_plain.as_deref() {
                    Some(raw) => Some(svc.cipher.encrypt(raw).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to encrypt certificate private key",
                        )
                    })?),
                    None => None,
                };

                let row = sqlx::query(&format!(
                    r#"
                    UPDATE "certificate"
                    SET
                        "name" = COALESCE($1, "name"),
                        "certificateData" = COALESCE($2, "certificateData"),
                        "privateKey" = COALESCE($3, "privateKey")
                    WHERE "certificateId" = $4 AND "organizationId" = $5
                    RETURNING {CERT_COLS_NO_KEY}
                    "#
                ))
                .bind(&next_name)
                .bind(&next_cert_data)
                .bind(&next_encrypted_key)
                .bind(&parsed.certificate_id)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                // Rewrite certificate files if certData or privateKey changed.
                if next_cert_data.is_some() || next_private_key_plain.is_some() {
                    let cert_path: String = existing.get("certificatePath");
                    let eff_cert_data = next_cert_data
                        .unwrap_or_else(|| existing.get::<String, _>("certificateData"));
                    let eff_key_plain = match next_private_key_plain {
                        Some(k) => Some(k),
                        None => svc
                            .cipher
                            .decrypt(&existing.get::<String, _>("privateKey"))
                            .ok(),
                    };

                    if let Some(key_plain) = eff_key_plain {
                        if let Some(target) = ssh_target {
                            sync_remote_cert_files(
                                &svc,
                                &target,
                                &cert_path,
                                &eff_cert_data,
                                &key_plain,
                            )
                            .await;
                        } else if server_id.is_none() {
                            write_local_cert_files(&svc, &cert_path, &eff_cert_data, &key_plain);
                        }
                    }
                }

                let mut val = cert_row_to_json(&row);
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("certificateConflicts".to_owned(), json!([]));
                }
                Ok(val)
            }
        });
    }

    // 5. certificates.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("certificates.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "certificate", "delete")?;
                let parsed: CertificateIdInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "organizationId", "certificatePath", "serverId"
                    FROM "certificate"
                    WHERE "certificateId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.certificate_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Certificate not found",
                    ));
                };

                if existing.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to delete this certificate",
                    ));
                }

                let server_id: Option<String> = existing.get("serverId");
                if let Some(ref sid) = server_id {
                    check_server_access(&svc, &org_id, &perms, sid).await?;
                }

                sqlx::query(
                    r#"DELETE FROM "certificate" WHERE "certificateId" = $1 AND "organizationId" = $2"#,
                )
                .bind(&parsed.certificate_id)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let cert_path: String = existing.get("certificatePath");
                if server_id.is_none() {
                    remove_local_cert_files(&svc, &cert_path);
                }

                Ok(Value::Bool(true))
            }
        });
    }
}
