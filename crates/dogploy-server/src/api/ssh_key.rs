//! Port of upstream `sshKey` tRPC router (7 procedures).
//!
//! Security invariants:
//! - `"ssh-key"."privateKey"` is encrypted with `FieldCipher` (`enc:v1:`) on write.
//! - `privateKey` (neither plaintext nor `enc:v1:` ciphertext) is NEVER selected or
//!   returned by `all`, `allForApps`, `one`, `create`, `update`, or `remove`.
//! - `sshKey.generate` returns a freshly generated `{ privateKey, publicKey }` pair
//!   matching upstream Dokploy (`type: "rsa" | "ed25519"`, defaulting to `"rsa"`
//!   with 4096 bits) without writing to `"ssh-key"`, and executes key generation
//!   inside `tokio::task::spawn_blocking` so RSA keygen never stalls Tokio workers.
//! - Client-supplied `organizationId` on `create` is ignored; the session org is used.
//! - Cross-org lookups return `FORBIDDEN` without disclosing key metadata.
//! - `create`, `update`, and `remove` enforce `require_sensitive_verification`.

use std::sync::Arc;

use chrono::Utc;
use dogploy_runtime::{generate_ed25519_keypair, generate_rsa_keypair};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};

const SSH_KEY_COLS_NO_PRIVATE: &str = r#"
    "sshKeyId", "publicKey", "name", "description",
    "createdAt", "lastUsedAt", "organizationId"
"#;

const DEFAULT_RSA_BITS: usize = 4096;
const DEFAULT_SSH_COMMENT: &str = "dokploy";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateSshKeyInput {
    name: String,
    #[serde(default)]
    description: Option<String>,
    public_key: String,
    private_key: String,
    #[allow(dead_code)]
    #[serde(default)]
    organization_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyIdInput {
    ssh_key_id: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenerateSshKeyInput {
    #[serde(default)]
    #[serde(rename = "type")]
    key_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSshKeyInput {
    ssh_key_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    last_used_at: Option<Option<String>>,
}

fn ssh_key_row_to_json(row: &PgRow) -> Value {
    json!({
        "sshKeyId": row.get::<String, _>("sshKeyId"),
        "publicKey": row.get::<String, _>("publicKey"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<Option<String>, _>("description"),
        "createdAt": row.get::<String, _>("createdAt"),
        "lastUsedAt": row.get::<Option<String>, _>("lastUsedAt"),
        "organizationId": row.get::<String, _>("organizationId"),
    })
}

fn validate_public_key(raw: &str) -> Result<(), TrpcError> {
    if raw.contains('\n') || raw.contains('\r') || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(TrpcError::bad_request("Invalid public key format"));
    }
    let mut parts = raw.split_whitespace();
    let Some(algo) = parts.next() else {
        return Err(TrpcError::bad_request("Invalid public key format"));
    };
    let Some(encoded) = parts.next() else {
        return Err(TrpcError::bad_request("Invalid public key format"));
    };
    if !matches!(algo, "ssh-rsa" | "ssh-ed25519") {
        return Err(TrpcError::bad_request("Invalid public key format"));
    }
    let valid_b64 = !encoded.is_empty()
        && encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !valid_b64 {
        return Err(TrpcError::bad_request("Invalid public key format"));
    }
    Ok(())
}

fn validate_private_key(raw: &str) -> Result<(), TrpcError> {
    let trimmed = raw.trim_end();
    let (header, footer) = if trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n") {
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "\n-----END OPENSSH PRIVATE KEY-----",
        )
    } else if trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----\n") {
        (
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "\n-----END RSA PRIVATE KEY-----",
        )
    } else {
        return Err(TrpcError::bad_request("Invalid private key format"));
    };

    let Some(after_header) = trimmed.strip_prefix(header) else {
        return Err(TrpcError::bad_request("Invalid private key format"));
    };
    let Some(body) = after_header.strip_suffix(footer) else {
        return Err(TrpcError::bad_request("Invalid private key format"));
    };
    let valid_body = !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\n'));
    if !valid_body {
        return Err(TrpcError::bad_request("Invalid private key format"));
    }
    Ok(())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. sshKey.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("sshKey.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "sshKeys", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: CreateSshKeyInput = parse_input(input)?;

                let name = parsed.name.trim().to_owned();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("SSH key name is required"));
                }
                validate_public_key(&parsed.public_key)?;
                validate_private_key(&parsed.private_key)?;

                let encrypted_private = svc.cipher.encrypt(&parsed.private_key).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to encrypt SSH private key",
                    )
                })?;

                let key_id = generate_id();
                let created_at = Utc::now().to_rfc3339();
                let row = sqlx::query(&format!(
                    r#"
                    INSERT INTO "ssh-key" (
                        "sshKeyId", "privateKey", "publicKey", "name",
                        "description", "createdAt", "organizationId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7)
                    RETURNING {SSH_KEY_COLS_NO_PRIVATE}
                    "#
                ))
                .bind(&key_id)
                .bind(&encrypted_private)
                .bind(&parsed.public_key)
                .bind(&name)
                .bind(&parsed.description)
                .bind(&created_at)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(ssh_key_row_to_json(&row))
            }
        });
    }

    // 2. sshKey.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("sshKey.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "sshKeys", "delete")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: SshKeyIdInput = parse_input(input)?;
                if parsed.ssh_key_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("sshKeyId is required"));
                }

                let existing_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organizationId" FROM "ssh-key" WHERE "sshKeyId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.ssh_key_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing_org) = existing_org else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "SSH Key not found"));
                };
                if existing_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to delete this SSH key",
                    ));
                }

                let linked_cloud_server: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "cloud_server" WHERE "sshKeyId" = $1)"#,
                )
                .bind(&parsed.ssh_key_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                if linked_cloud_server {
                    return Err(TrpcError::bad_request(
                        "This SSH key is used by a cloud server and cannot be deleted.",
                    ));
                }

                let deleted = sqlx::query(&format!(
                    r#"
                    DELETE FROM "ssh-key"
                    WHERE "sshKeyId" = $1 AND "organizationId" = $2
                    RETURNING {SSH_KEY_COLS_NO_PRIVATE}
                    "#
                ))
                .bind(&parsed.ssh_key_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "SSH Key not found"))?;

                Ok(ssh_key_row_to_json(&deleted))
            }
        });
    }

    // 3. sshKey.one
    {
        let svc = Arc::clone(&services);
        router.register_query("sshKey.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "sshKeys", "read")?;
                let parsed: SshKeyIdInput = parse_input(input)?;
                if parsed.ssh_key_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("sshKeyId is required"));
                }

                let row = sqlx::query(&format!(
                    r#"
                    SELECT {SSH_KEY_COLS_NO_PRIVATE}
                    FROM "ssh-key"
                    WHERE "sshKeyId" = $1
                    LIMIT 1
                    "#
                ))
                .bind(&parsed.ssh_key_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "SSH Key not found"))?;

                if row.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this SSH key",
                    ));
                }

                Ok(ssh_key_row_to_json(&row))
            }
        });
    }

    // 4. sshKey.all
    {
        let svc = Arc::clone(&services);
        router.register_query("sshKey.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "sshKeys", "read")?;

                let rows = sqlx::query(&format!(
                    r#"
                    SELECT {SSH_KEY_COLS_NO_PRIVATE}
                    FROM "ssh-key"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#
                ))
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Array(rows.iter().map(ssh_key_row_to_json).collect()))
            }
        });
    }

    // 5. sshKey.allForApps
    {
        let svc = Arc::clone(&services);
        router.register_query("sshKey.allForApps", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, _perms) = require_org_ctx(&svc, &ctx).await?;

                let rows = sqlx::query(
                    r#"
                    SELECT "sshKeyId", "name"
                    FROM "ssh-key"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        json!({
                            "sshKeyId": r.get::<String, _>("sshKeyId"),
                            "name": r.get::<String, _>("name"),
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 6. sshKey.generate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("sshKey.generate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "sshKeys", "read")?;
                let parsed: GenerateSshKeyInput = if input.is_null() {
                    GenerateSshKeyInput::default()
                } else {
                    parse_input(input)?
                };

                let key_type = parsed.key_type.unwrap_or_else(|| "rsa".to_owned());
                let (private_key, public_key) = match key_type.as_str() {
                    "rsa" => tokio::task::spawn_blocking(|| {
                        generate_rsa_keypair(DEFAULT_RSA_BITS, DEFAULT_SSH_COMMENT)
                    })
                    .await
                    .map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "SSH key generation task failed",
                        )
                    })?
                    .map_err(|err| {
                        tracing::error!(error = %err, "RSA keypair generation failed");
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to generate SSH keypair",
                        )
                    })?,
                    "ed25519" => tokio::task::spawn_blocking(|| {
                        generate_ed25519_keypair(DEFAULT_SSH_COMMENT)
                    })
                    .await
                    .map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "SSH key generation task failed",
                        )
                    })?
                    .map_err(|err| {
                        tracing::error!(error = %err, "Ed25519 keypair generation failed");
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to generate SSH keypair",
                        )
                    })?,
                    _ => {
                        return Err(TrpcError::bad_request(
                            "Invalid SSH key type: expected 'rsa' or 'ed25519'",
                        ));
                    }
                };

                Ok(json!({
                    "privateKey": private_key,
                    "publicKey": public_key,
                }))
            }
        });
    }

    // 7. sshKey.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("sshKey.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "sshKeys", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: UpdateSshKeyInput = parse_input(input)?;
                if parsed.ssh_key_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("sshKeyId is required"));
                }

                let existing_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organizationId" FROM "ssh-key" WHERE "sshKeyId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.ssh_key_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing_org) = existing_org else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "SSH Key not found"));
                };
                if existing_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to update this SSH key",
                    ));
                }

                let next_name = parsed.name.as_deref().map(str::trim).map(str::to_owned);
                if next_name.as_deref() == Some("") {
                    return Err(TrpcError::bad_request("SSH key name must not be empty"));
                }
                let update_desc = parsed.description.is_some();
                let desc_val = parsed.description.flatten();
                let update_last_used = parsed.last_used_at.is_some();
                let last_used_val = parsed.last_used_at.flatten();

                let row = sqlx::query(&format!(
                    r#"
                    UPDATE "ssh-key"
                    SET
                        "name" = COALESCE($1, "name"),
                        "description" = CASE WHEN $2 THEN $3 ELSE "description" END,
                        "lastUsedAt" = CASE WHEN $4 THEN $5 ELSE "lastUsedAt" END
                    WHERE "sshKeyId" = $6 AND "organizationId" = $7
                    RETURNING {SSH_KEY_COLS_NO_PRIVATE}
                    "#
                ))
                .bind(&next_name)
                .bind(update_desc)
                .bind(desc_val)
                .bind(update_last_used)
                .bind(last_used_val)
                .bind(&parsed.ssh_key_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "SSH Key not found"))?;

                Ok(ssh_key_row_to_json(&row))
            }
        });
    }
}
