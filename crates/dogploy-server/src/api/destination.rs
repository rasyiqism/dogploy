//! Port of upstream `destination` tRPC router (8 procedures).
//!
//! Security invariants:
//! - `accessKey`, `secretAccessKey`, and `encryptionKey` (when present) are
//!   encrypted with `FieldCipher` (`enc:v1:`) on `create` and `update`.
//! - `accessKey`, `secretAccessKey`, and `encryptionKey` (neither plaintext nor
//!   `enc:v1:` ciphertext) are NEVER returned on `all`, `one`, `create`, `update`,
//!   or `remove`.
//! - `endpoint` is validated against SSRF rules via
//!   `git_http::validate_outbound_url(..., true)` on `create`, `update`, and
//!   `testConnection` (blocking cloud metadata and non-canonical numeric IPv4
//!   while allowing RFC1918/LAN, loopback, and Tailscale `100.64.0.0/10` for
//!   self-hosted MinIO/Garage/RustFS).
//! - `testConnection` feeds the rclone config file over stdin into a `umask 077`
//!   temp file cleaned up by a `trap` on `EXIT` so credentials NEVER appear on
//!   command argv or logs.
//! - `additionalFlags` are strictly validated and disallowed override flags
//!   (`--config`, `--s3-env-auth`, `--s3-access-key-id`, etc.) are rejected.
//! - Cross-org lookups/mutations fail closed with `NOT_FOUND`.
//! - `create`, `update`, and `remove` enforce `require_sensitive_verification`.
//! - No database transaction is held across network or rclone I/O.

use std::sync::Arc;

use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::db_common::{assert_server_accessible, run_db_shell_with_stdin, sq};
use crate::api::git_http::{decrypt_secret_opt, validate_outbound_url};

const DESTINATION_COLS_SAFE: &str = r#"
    "destinationId", "name", "provider", "bucket", "region", "endpoint",
    "additionalFlags", "encryptionEnabled", "organizationId", "createdAt"::text AS "createdAt"
"#;

const DISALLOWED_RCLONE_FLAGS: &[&str] = &[
    "--config",
    "--s3-env-auth",
    "--s3-access-key-id",
    "--s3-secret-access-key",
    "--s3-session-token",
    "--s3-endpoint",
    "--s3-provider",
    "--s3-region",
    "--log-file",
    "--dump",
    "--dump-headers",
    "--dump-bodies",
    "--dump-auth",
    "--dump-filters",
    "--ask-password",
    "--password-command",
    "--rc",
    "--rc-addr",
    "--rc-htpasswd",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDestinationInput {
    name: String,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    access_key: String,
    #[serde(default)]
    secret_access_key: String,
    bucket: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    additional_flags: Vec<String>,
    #[serde(default)]
    encryption_enabled: bool,
    #[serde(default)]
    encryption_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DestinationIdInput {
    destination_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDestinationInput {
    destination_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    provider: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    access_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    secret_access_key: Option<Option<String>>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    additional_flags: Option<Option<Vec<String>>>,
    #[serde(default)]
    encryption_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    encryption_key: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestConnectionInput {
    #[serde(default)]
    destination_id: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    access_key: Option<String>,
    #[serde(default)]
    secret_access_key: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    additional_flags: Option<Vec<String>>,
    #[serde(default)]
    server_id: Option<String>,
}

/// Parameters for building a secret-safe rclone config payload and shell command.
#[derive(Debug, Clone)]
pub struct RcloneTestParams<'a> {
    pub provider: Option<&'a str>,
    pub access_key: &'a str,
    pub secret_access_key: &'a str,
    pub bucket: &'a str,
    pub region: &'a str,
    pub endpoint: &'a str,
    pub additional_flags: &'a [String],
}

/// Shell command and stdin INI config payload for `rclone --config "$cfgf" lsd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcloneCommand {
    pub command: String,
    pub config_stdin: String,
}

fn destination_row_to_json(row: &PgRow) -> Value {
    json!({
        "destinationId": row.get::<String, _>("destinationId"),
        "name": row.get::<String, _>("name"),
        "provider": row.get::<Option<String>, _>("provider"),
        "bucket": row.get::<String, _>("bucket"),
        "region": row.get::<String, _>("region"),
        "endpoint": row.get::<String, _>("endpoint"),
        "additionalFlags": row.get::<Option<Vec<String>>, _>("additionalFlags"),
        "encryptionEnabled": row.get::<bool, _>("encryptionEnabled"),
        "organizationId": row.get::<String, _>("organizationId"),
        "createdAt": row.get::<String, _>("createdAt"),
    })
}

fn destination_option_row_to_json(row: &PgRow) -> Value {
    json!({
        "destinationId": row.get::<String, _>("destinationId"),
        "name": row.get::<String, _>("name"),
        "encryptionEnabled": row.get::<bool, _>("encryptionEnabled"),
    })
}

pub(super) fn validate_no_control_chars(label: &str, value: &str) -> Result<(), TrpcError> {
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(TrpcError::bad_request(format!(
            "{label} must not contain control characters or newlines"
        )));
    }
    Ok(())
}

fn validate_required_no_control(label: &str, value: &str) -> Result<(), TrpcError> {
    if value.trim().is_empty() {
        return Err(TrpcError::bad_request(format!("{label} is required")));
    }
    validate_no_control_chars(label, value)
}

pub(super) fn validate_bucket(bucket: &str) -> Result<(), TrpcError> {
    if bucket.trim().is_empty() {
        return Err(TrpcError::bad_request("bucket is required"));
    }
    if bucket.starts_with('-')
        || bucket
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b':' | b'/'))
    {
        return Err(TrpcError::bad_request("Invalid bucket name"));
    }
    Ok(())
}

pub(super) fn validate_additional_flag(flag: &str) -> Result<(), TrpcError> {
    let trimmed = flag.trim();
    if trimmed.is_empty() || trimmed != flag {
        return Err(TrpcError::bad_request(
            "Invalid flag format. Must start with -- (e.g. --s3-sign-accept-encoding=false)",
        ));
    }
    if !trimmed.starts_with("--") {
        return Err(TrpcError::bad_request(
            "Invalid flag format. Must start with -- (e.g. --s3-sign-accept-encoding=false)",
        ));
    }

    let (name_part, val_part) = match trimmed.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (trimmed, None),
    };

    if name_part.len() <= 2
        || !name_part[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(TrpcError::bad_request(
            "Invalid flag format. Must start with -- (e.g. --s3-sign-accept-encoding=false)",
        ));
    }

    if let Some(v) = val_part {
        if v.is_empty()
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-'))
        {
            return Err(TrpcError::bad_request(
                "Invalid flag format. Must start with -- (e.g. --s3-sign-accept-encoding=false)",
            ));
        }
    }

    let lower_name = name_part.to_ascii_lowercase();
    if DISALLOWED_RCLONE_FLAGS.iter().any(|d| lower_name == *d) {
        return Err(TrpcError::bad_request(format!(
            "The {name_part} flag is not allowed in additional flags"
        )));
    }

    Ok(())
}

pub(super) fn validate_additional_flags(flags: &[String]) -> Result<(), TrpcError> {
    for flag in flags {
        validate_additional_flag(flag)?;
    }
    Ok(())
}

pub(super) async fn validate_endpoint(endpoint: &str) -> Result<(), TrpcError> {
    if endpoint.is_empty() {
        return Ok(());
    }
    validate_no_control_chars("endpoint", endpoint)?;
    let _ = validate_outbound_url(endpoint, true).await?;
    Ok(())
}

pub(super) fn validate_key_pair(access_key: &str, secret_access_key: &str) -> Result<(), TrpcError> {
    let has_access = !access_key.trim().is_empty();
    let has_secret = !secret_access_key.trim().is_empty();
    if has_access != has_secret {
        return Err(TrpcError::bad_request(
            "Both Access Key ID and Secret Access Key must be provided together, or both left empty to use IAM role / environment credentials",
        ));
    }
    Ok(())
}

pub(super) fn assert_env_auth_allowed(
    access_key: &str,
    secret_access_key: &str,
    role: &str,
) -> Result<(), TrpcError> {
    if !access_key.trim().is_empty() || !secret_access_key.trim().is_empty() {
        return Ok(());
    }
    if role != "owner" {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only the organization owner can use IAM role / environment authentication",
        ));
    }
    Ok(())
}

/// Decrypted destination configuration scoped to a single organization.
/// Never serialize or log this struct.
pub(super) struct DestinationSecrets {
    pub provider: Option<String>,
    pub access_key: String,
    pub secret_access_key: String,
    pub bucket: String,
    pub region: String,
    pub endpoint: String,
    pub additional_flags: Vec<String>,
    #[allow(dead_code)]
    pub encryption_enabled: bool,
    #[allow(dead_code)]
    pub encryption_key: Option<String>,
}

/// Loads and decrypts an organization-scoped destination row, returning
/// `NOT_FOUND` for missing or cross-org IDs.
pub(super) async fn load_destination_secrets(
    services: &AppServices,
    destination_id: &str,
    org_id: &str,
) -> Result<DestinationSecrets, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "provider", "accessKey", "secretAccessKey",
            "bucket", "region", "endpoint", "additionalFlags",
            "encryptionEnabled", "encryptionKey"
        FROM "destination"
        WHERE "destinationId" = $1 AND "organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(destination_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Destination not found"))?;

    let enc_access: String = row.get("accessKey");
    let enc_secret: String = row.get("secretAccessKey");
    let enc_key: Option<String> = row.get("encryptionKey");

    let access_key = decrypt_secret_opt(&services.cipher, Some(&enc_access))?.unwrap_or_default();
    let secret_access_key =
        decrypt_secret_opt(&services.cipher, Some(&enc_secret))?.unwrap_or_default();
    let encryption_key = match enc_key {
        Some(k) if !k.is_empty() => decrypt_secret_opt(&services.cipher, Some(&k))?,
        _ => None,
    };

    Ok(DestinationSecrets {
        provider: row.get("provider"),
        access_key,
        secret_access_key,
        bucket: row.get("bucket"),
        region: row.get("region"),
        endpoint: row.get("endpoint"),
        additional_flags: row
            .get::<Option<Vec<String>>, _>("additionalFlags")
            .unwrap_or_default(),
        encryption_enabled: row.get("encryptionEnabled"),
        encryption_key,
    })
}

fn validate_encryption_key(key: &str) -> Result<(), TrpcError> {
    if key.starts_with("enc:v1:") {
        return Err(TrpcError::bad_request("Invalid encryption key"));
    }
    if key.chars().count() < 16 {
        return Err(TrpcError::bad_request(
            "The encryption key must be at least 16 characters",
        ));
    }
    validate_no_control_chars("encryptionKey", key)
}

fn encrypt_optional_secret(
    services: &AppServices,
    raw: &str,
) -> Result<String, TrpcError> {
    if raw.trim().is_empty() {
        return Ok(String::new());
    }
    services.cipher.encrypt(raw).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt credential",
        )
    })
}

/// Builds a secret-safe rclone INI config payload and shell command using an
/// arbitrary pre-validated rclone subcommand/arguments list.
///
/// Credentials are NEVER placed on the command argv; they are piped over stdin
/// into a `mktemp` file created under `umask 077` and removed via `trap` on `EXIT`.
pub(super) fn build_rclone_config_and_custom_cmd(
    params: &RcloneTestParams<'_>,
    rclone_args: &[String],
) -> Result<RcloneCommand, TrpcError> {
    if let Some(p) = params.provider {
        validate_no_control_chars("provider", p)?;
    }
    validate_no_control_chars("accessKey", params.access_key)?;
    validate_no_control_chars("secretAccessKey", params.secret_access_key)?;
    validate_bucket(params.bucket)?;
    validate_no_control_chars("region", params.region)?;
    validate_no_control_chars("endpoint", params.endpoint)?;
    validate_key_pair(params.access_key, params.secret_access_key)?;
    validate_additional_flags(params.additional_flags)?;

    let mut cfg = String::from("[dest]\ntype = s3\n");
    if let Some(provider) = params.provider.filter(|s| !s.is_empty()) {
        cfg.push_str(&format!("provider = {provider}\n"));
    }
    let has_keys =
        !params.access_key.trim().is_empty() && !params.secret_access_key.trim().is_empty();
    if has_keys {
        cfg.push_str(&format!("access_key_id = {}\n", params.access_key));
        cfg.push_str(&format!("secret_access_key = {}\n", params.secret_access_key));
    } else {
        cfg.push_str("env_auth = true\n");
    }
    if !params.region.is_empty() {
        cfg.push_str(&format!("region = {}\n", params.region));
    }
    if !params.endpoint.is_empty() {
        cfg.push_str(&format!("endpoint = {}\n", params.endpoint));
    }
    cfg.push_str("no_check_bucket = true\nforce_path_style = true\n");

    let mut parts: Vec<String> = vec![r#"rclone --config "$cfgf""#.to_owned()];
    parts.extend(rclone_args.iter().cloned());

    let command = format!(
        r#"umask 077; cfgf="$(mktemp)" || exit 1; trap 'rm -f "$cfgf"' EXIT; cat > "$cfgf" || exit 1; {}"#,
        parts.join(" ")
    );

    Ok(RcloneCommand {
        command,
        config_stdin: cfg,
    })
}

/// Builds a secret-safe `rclone --config "$cfgf" lsd` shell command and its
/// stdin INI config payload.
///
/// Credentials are NEVER placed on the command argv; they are piped over stdin
/// into a `mktemp` file created under `umask 077` and removed via `trap` on `EXIT`.
pub fn build_rclone_config_and_cmd(
    params: &RcloneTestParams<'_>,
) -> Result<RcloneCommand, TrpcError> {
    let mut args = vec![
        "lsd".to_owned(),
        "--retries 1".to_owned(),
        "--low-level-retries 1".to_owned(),
        "--timeout 10s".to_owned(),
        "--contimeout 5s".to_owned(),
    ];
    for flag in params.additional_flags {
        args.push(sq(flag)?);
    }
    args.push(sq(&format!("dest:{}", params.bucket))?);
    build_rclone_config_and_custom_cmd(params, &args)
}

/// Registers all 8 `destination.*` tRPC procedures.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. destination.all
    {
        let svc = Arc::clone(&services);
        router.register_query("destination.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "destination", "read")?;

                let sql = format!(
                    r#"SELECT {DESTINATION_COLS_SAFE} FROM "destination" WHERE "organizationId" = $1 ORDER BY "createdAt" DESC"#
                );
                let rows = sqlx::query(&sql)
                    .bind(&org_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Array(
                    rows.iter().map(destination_row_to_json).collect(),
                ))
            }
        });
    }

    // 2. destination.backupOptions
    {
        let svc = Arc::clone(&services);
        router.register_query("destination.backupOptions", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "backup", "read")?;

                let rows = sqlx::query(
                    r#"
                    SELECT "destinationId", "name", "encryptionEnabled"
                    FROM "destination"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Array(
                    rows.iter().map(destination_option_row_to_json).collect(),
                ))
            }
        });
    }

    // 3. destination.volumeBackupOptions
    {
        let svc = Arc::clone(&services);
        router.register_query("destination.volumeBackupOptions", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "volumeBackup", "read")?;

                let rows = sqlx::query(
                    r#"
                    SELECT "destinationId", "name", "encryptionEnabled"
                    FROM "destination"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Array(
                    rows.iter().map(destination_option_row_to_json).collect(),
                ))
            }
        });
    }

    // 4. destination.one
    {
        let svc = Arc::clone(&services);
        router.register_query("destination.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "destination", "read")?;
                let input: DestinationIdInput = parse_input(input)?;

                let sql = format!(
                    r#"SELECT {DESTINATION_COLS_SAFE} FROM "destination" WHERE "destinationId" = $1 AND "organizationId" = $2 LIMIT 1"#
                );
                let row = sqlx::query(&sql)
                    .bind(&input.destination_id)
                    .bind(&org_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Destination not found"))?;

                Ok(destination_row_to_json(&row))
            }
        });
    }

    // 5. destination.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("destination.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "destination", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let input: CreateDestinationInput = parse_input(input)?;
                validate_required_no_control("name", &input.name)?;
                if let Some(ref p) = input.provider {
                    validate_no_control_chars("provider", p)?;
                }
                validate_no_control_chars("accessKey", &input.access_key)?;
                validate_no_control_chars("secretAccessKey", &input.secret_access_key)?;
                validate_bucket(&input.bucket)?;
                validate_no_control_chars("region", &input.region)?;
                validate_endpoint(&input.endpoint).await?;
                validate_additional_flags(&input.additional_flags)?;
                validate_key_pair(&input.access_key, &input.secret_access_key)?;
                assert_env_auth_allowed(&input.access_key, &input.secret_access_key, &perms.role)?;

                let enc_key_plain = input.encryption_key.as_deref().filter(|s| !s.is_empty());
                if let Some(k) = enc_key_plain {
                    validate_encryption_key(k)?;
                }
                if input.encryption_enabled && enc_key_plain.is_none() {
                    return Err(TrpcError::bad_request(
                        "An encryption key is required to encrypt backups",
                    ));
                }

                let enc_access = encrypt_optional_secret(&svc, &input.access_key)?;
                let enc_secret = encrypt_optional_secret(&svc, &input.secret_access_key)?;
                let enc_encryption_key = match enc_key_plain {
                    Some(k) => Some(svc.cipher.encrypt(k).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to encrypt encryption key",
                        )
                    })?),
                    None => None,
                };

                let dest_id = generate_id();
                let sql = format!(
                    r#"
                    INSERT INTO "destination" (
                        "destinationId", "name", "provider", "accessKey", "secretAccessKey",
                        "bucket", "region", "endpoint", "additionalFlags",
                        "encryptionEnabled", "encryptionKey", "organizationId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                    RETURNING {DESTINATION_COLS_SAFE}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&dest_id)
                    .bind(&input.name)
                    .bind(&input.provider)
                    .bind(&enc_access)
                    .bind(&enc_secret)
                    .bind(&input.bucket)
                    .bind(&input.region)
                    .bind(&input.endpoint)
                    .bind(&input.additional_flags)
                    .bind(input.encryption_enabled)
                    .bind(&enc_encryption_key)
                    .bind(&org_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(destination_row_to_json(&row))
            }
        });
    }

    // 6. destination.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("destination.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "destination", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let input: UpdateDestinationInput = parse_input(input)?;
                let existing = sqlx::query(
                    r#"
                    SELECT
                        "name", "provider", "accessKey", "secretAccessKey",
                        "bucket", "region", "endpoint", "additionalFlags",
                        "encryptionEnabled", "encryptionKey"
                    FROM "destination"
                    WHERE "destinationId" = $1 AND "organizationId" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&input.destination_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Destination not found"))?;

                let next_name = input
                    .name
                    .unwrap_or_else(|| existing.get::<String, _>("name"));
                validate_required_no_control("name", &next_name)?;

                let next_provider = match input.provider {
                    Some(v) => v,
                    None => existing.get::<Option<String>, _>("provider"),
                };
                if let Some(ref p) = next_provider {
                    validate_no_control_chars("provider", p)?;
                }

                let next_bucket = input
                    .bucket
                    .unwrap_or_else(|| existing.get::<String, _>("bucket"));
                validate_bucket(&next_bucket)?;

                let next_region = input
                    .region
                    .unwrap_or_else(|| existing.get::<String, _>("region"));
                validate_no_control_chars("region", &next_region)?;

                let next_endpoint = input
                    .endpoint
                    .unwrap_or_else(|| existing.get::<String, _>("endpoint"));
                validate_endpoint(&next_endpoint).await?;

                let next_flags: Option<Vec<String>> = match input.additional_flags {
                    Some(v) => v,
                    None => existing.get::<Option<Vec<String>>, _>("additionalFlags"),
                };
                if let Some(ref flags) = next_flags {
                    validate_additional_flags(flags)?;
                }

                let existing_access_raw: String = existing.get("accessKey");
                let existing_secret_raw: String = existing.get("secretAccessKey");
                let (next_access_plain, next_access_stored) = match input.access_key {
                    None => {
                        let plain = decrypt_secret_opt(&svc.cipher, Some(&existing_access_raw))?
                            .unwrap_or_default();
                        (plain, existing_access_raw)
                    }
                    Some(None) => (String::new(), String::new()),
                    Some(Some(val)) => {
                        validate_no_control_chars("accessKey", &val)?;
                        let stored = encrypt_optional_secret(&svc, &val)?;
                        let plain = if val.trim().is_empty() {
                            String::new()
                        } else {
                            val
                        };
                        (plain, stored)
                    }
                };
                let (next_secret_plain, next_secret_stored) = match input.secret_access_key {
                    None => {
                        let plain = decrypt_secret_opt(&svc.cipher, Some(&existing_secret_raw))?
                            .unwrap_or_default();
                        (plain, existing_secret_raw)
                    }
                    Some(None) => (String::new(), String::new()),
                    Some(Some(val)) => {
                        validate_no_control_chars("secretAccessKey", &val)?;
                        let stored = encrypt_optional_secret(&svc, &val)?;
                        let plain = if val.trim().is_empty() {
                            String::new()
                        } else {
                            val
                        };
                        (plain, stored)
                    }
                };
                validate_key_pair(&next_access_plain, &next_secret_plain)?;
                assert_env_auth_allowed(&next_access_plain, &next_secret_plain, &perms.role)?;

                let next_encryption_enabled = input
                    .encryption_enabled
                    .unwrap_or_else(|| existing.get::<bool, _>("encryptionEnabled"));
                let existing_enc_key: Option<String> = existing.get("encryptionKey");
                let next_enc_key_stored: Option<String> = match input.encryption_key {
                    None => existing_enc_key,
                    Some(None) => None,
                    Some(Some(val)) => {
                        if val.is_empty() {
                            None
                        } else {
                            validate_encryption_key(&val)?;
                            Some(svc.cipher.encrypt(&val).map_err(|_| {
                                TrpcError::new(
                                    TrpcErrorCode::InternalServerError,
                                    "Failed to encrypt encryption key",
                                )
                            })?)
                        }
                    }
                };
                if next_encryption_enabled
                    && next_enc_key_stored.as_deref().is_none_or(str::is_empty)
                {
                    return Err(TrpcError::bad_request(
                        "An encryption key is required to encrypt backups",
                    ));
                }

                let sql = format!(
                    r#"
                    UPDATE "destination"
                    SET
                        "name" = $1,
                        "provider" = $2,
                        "accessKey" = $3,
                        "secretAccessKey" = $4,
                        "bucket" = $5,
                        "region" = $6,
                        "endpoint" = $7,
                        "additionalFlags" = $8,
                        "encryptionEnabled" = $9,
                        "encryptionKey" = $10
                    WHERE "destinationId" = $11 AND "organizationId" = $12
                    RETURNING {DESTINATION_COLS_SAFE}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&next_name)
                    .bind(&next_provider)
                    .bind(&next_access_stored)
                    .bind(&next_secret_stored)
                    .bind(&next_bucket)
                    .bind(&next_region)
                    .bind(&next_endpoint)
                    .bind(&next_flags)
                    .bind(next_encryption_enabled)
                    .bind(&next_enc_key_stored)
                    .bind(&input.destination_id)
                    .bind(&org_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Destination not found"))?;

                Ok(destination_row_to_json(&row))
            }
        });
    }

    // 7. destination.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("destination.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "destination", "delete")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let input: DestinationIdInput = parse_input(input)?;

                let sql = format!(
                    r#"
                    DELETE FROM "destination"
                    WHERE "destinationId" = $1 AND "organizationId" = $2
                    RETURNING {DESTINATION_COLS_SAFE}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&input.destination_id)
                    .bind(&org_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Destination not found"))?;

                Ok(destination_row_to_json(&row))
            }
        });
    }

    // 8. destination.testConnection
    {
        let svc = Arc::clone(&services);
        router.register_mutation("destination.testConnection", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "destination", "create")?;
                let input: TestConnectionInput = parse_input(input)?;

                let server_id = input
                    .server_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(sid) = server_id {
                    assert_server_accessible(&svc.pool, sid, &org_id, &perms).await?;
                }

                let (provider, access_key, secret_access_key, bucket, region, endpoint, flags) =
                    if let Some(dest_id) = input
                        .destination_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let row = sqlx::query(
                            r#"
                            SELECT
                                "provider", "accessKey", "secretAccessKey",
                                "bucket", "region", "endpoint", "additionalFlags"
                            FROM "destination"
                            WHERE "destinationId" = $1 AND "organizationId" = $2
                            LIMIT 1
                            "#,
                        )
                        .bind(dest_id)
                        .bind(&org_id)
                        .fetch_optional(&svc.pool)
                        .await
                        .map_err(map_db_err)?
                        .ok_or_else(|| {
                            TrpcError::new(TrpcErrorCode::NotFound, "Destination not found")
                        })?;

                        let enc_access: String = row.get("accessKey");
                        let enc_secret: String = row.get("secretAccessKey");
                        let access = decrypt_secret_opt(&svc.cipher, Some(&enc_access))?
                            .unwrap_or_default();
                        let secret = decrypt_secret_opt(&svc.cipher, Some(&enc_secret))?
                            .unwrap_or_default();
                        (
                            row.get::<Option<String>, _>("provider"),
                            access,
                            secret,
                            row.get::<String, _>("bucket"),
                            row.get::<String, _>("region"),
                            row.get::<String, _>("endpoint"),
                            row.get::<Option<Vec<String>>, _>("additionalFlags")
                                .unwrap_or_default(),
                        )
                    } else {
                        (
                            input.provider,
                            input.access_key.unwrap_or_default(),
                            input.secret_access_key.unwrap_or_default(),
                            input.bucket.unwrap_or_default(),
                            input.region.unwrap_or_default(),
                            input.endpoint.unwrap_or_default(),
                            input.additional_flags.unwrap_or_default(),
                        )
                    };

                if let Some(ref p) = provider {
                    validate_no_control_chars("provider", p)?;
                }
                validate_no_control_chars("accessKey", &access_key)?;
                validate_no_control_chars("secretAccessKey", &secret_access_key)?;
                validate_bucket(&bucket)?;
                validate_no_control_chars("region", &region)?;
                validate_endpoint(&endpoint).await?;
                validate_additional_flags(&flags)?;
                validate_key_pair(&access_key, &secret_access_key)?;
                assert_env_auth_allowed(&access_key, &secret_access_key, &perms.role)?;

                let rclone_cmd = build_rclone_config_and_cmd(&RcloneTestParams {
                    provider: provider.as_deref(),
                    access_key: &access_key,
                    secret_access_key: &secret_access_key,
                    bucket: &bucket,
                    region: &region,
                    endpoint: &endpoint,
                    additional_flags: &flags,
                })?;

                run_db_shell_with_stdin(
                    &svc,
                    server_id,
                    &rclone_cmd.command,
                    rclone_cmd.config_stdin.as_bytes(),
                )
                .await
                .map_err(|_| TrpcError::bad_request("Error connecting to bucket"))?;

                Ok(Value::Null)
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_rclone_config_and_cmd_keeps_secrets_off_argv() {
        let secret = "SUPER_SECRET_KEY_XYZ_987654";
        let access = "AKIA_ACCESS_KEY_123456";
        let flags = vec!["--s3-sign-accept-encoding=false".to_owned()];

        let out = build_rclone_config_and_cmd(&RcloneTestParams {
            provider: Some("Minio"),
            access_key: access,
            secret_access_key: secret,
            bucket: "my-backups",
            region: "us-east-1",
            endpoint: "http://10.0.0.5:9000",
            additional_flags: &flags,
        })
        .expect("build rclone cmd");

        assert!(
            !out.command.contains(secret),
            "secretAccessKey must never appear in command argv: {}",
            out.command
        );
        assert!(
            !out.command.contains(access),
            "accessKey must never appear in command argv: {}",
            out.command
        );
        assert!(out.command.contains("umask 077;"));
        assert!(out.command.contains(r#"trap 'rm -f "$cfgf"' EXIT;"#));
        assert!(out.command.contains(r#"cat > "$cfgf" || exit 1;"#));
        assert!(out.command.contains(r#"rclone --config "$cfgf" lsd"#));
        assert!(out.command.contains("'--s3-sign-accept-encoding=false'"));
        assert!(out.command.contains("'dest:my-backups'"));

        assert!(out.config_stdin.contains("[dest]"));
        assert!(out.config_stdin.contains("type = s3"));
        assert!(out.config_stdin.contains("provider = Minio"));
        assert!(out
            .config_stdin
            .contains(&format!("access_key_id = {access}")));
        assert!(out
            .config_stdin
            .contains(&format!("secret_access_key = {secret}")));
        assert!(out.config_stdin.contains("region = us-east-1"));
        assert!(out.config_stdin.contains("endpoint = http://10.0.0.5:9000"));
        assert!(out.config_stdin.contains("no_check_bucket = true"));
        assert!(out.config_stdin.contains("force_path_style = true"));
    }

    #[test]
    fn build_rclone_config_uses_env_auth_when_keys_empty() {
        let out = build_rclone_config_and_cmd(&RcloneTestParams {
            provider: Some("AWS"),
            access_key: "",
            secret_access_key: "",
            bucket: "env-auth-bucket",
            region: "us-west-2",
            endpoint: "",
            additional_flags: &[],
        })
        .expect("build rclone cmd");

        assert!(out.config_stdin.contains("env_auth = true"));
        assert!(!out.config_stdin.contains("access_key_id"));
        assert!(!out.config_stdin.contains("secret_access_key"));
    }

    #[test]
    fn additional_flags_reject_overrides_and_shell_meta() {
        assert!(validate_additional_flag("--s3-sign-accept-encoding=false").is_ok());
        assert!(validate_additional_flag("--s3-chunk-size=64M").is_ok());
        assert!(validate_additional_flag("--no-check-certificate").is_ok());

        for bad in [
            "--config=/etc/passwd",
            "--s3-env-auth=true",
            "--s3-env-auth",
            "--s3-access-key-id=AKIA",
            "--s3-secret-access-key=SECRET",
            "--s3-endpoint=http://169.254.169.254",
            "--log-file=/tmp/out",
            "--password-command=id",
            "--dump-headers",
            "positional",
            "--flag;id",
            "--flag=$(whoami)",
            "--flag=a\nb",
            "--flag=a b",
        ] {
            assert!(
                validate_additional_flag(bad).is_err(),
                "expected flag {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn bucket_and_control_char_validation() {
        assert!(validate_bucket("my-backups.v1").is_ok());
        for bad in ["", "  ", "-leading-dash", "bucket/sub", "remote:bucket", "a\nb"] {
            assert!(
                validate_bucket(bad).is_err(),
                "expected bucket {bad:?} to be rejected"
            );
        }
    }
}
