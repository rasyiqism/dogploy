//! Port of upstream `projectExportImport` tRPC router (3 procedures).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::rngs::OsRng;
use rand::RngCore;
use scrypt::{scrypt, Params as ScryptParams};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;

use crate::api::context::{
    generate_id, map_db_err, parse_input, require_org_ctx, require_permission, AppServices,
};

const BUNDLE_FORMAT: &str = "dokploy-project-export";
const BUNDLE_FORMAT_VERSION: u64 = 1;
const BUNDLE_EXTENSION: &str = ".dokploy";
const MIN_PASSPHRASE_LENGTH: usize = 12;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENVIRONMENTS: usize = 100;
const MAX_SERVICES: usize = 500;
const AAD: &[u8] = b"dokploy-project-export:1";

const DROPPED_FIELDS: &[&str] = &[
    "createdAt",
    "serverId",
    "buildServerId",
    "githubId",
    "gitlabId",
    "giteaId",
    "bitbucketId",
    "azureDevopsId",
    "refreshToken",
    "registryId",
    "buildRegistryId",
    "rollbackRegistryId",
    "customGitSSHKeyId",
    "networkIds",
    "organizationId",
    "assignedTo",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportInput {
    project_id: String,
    #[serde(default)]
    service_ids: Option<Vec<String>>,
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportPreviewInput {
    bundle: String,
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportInput {
    bundle: String,
    passphrase: String,
    #[serde(default)]
    server_id: Option<String>,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], TrpcError> {
    // Matches upstream Node crypto.scrypt(passphrase, salt, 32, { N: 32768, r: 8, p: 1 })
    // log2(32768) = 15
    let params = ScryptParams::new(15, 8, 1)
        .map_err(|_| TrpcError::bad_request("Invalid KDF parameters"))?;
    let mut key = [0u8; 32];
    scrypt(passphrase.as_bytes(), salt, &params, &mut key)
        .map_err(|_| TrpcError::bad_request("Failed to derive encryption key"))?;
    Ok(key)
}

fn encrypt_bundle_payload(json_str: &str, passphrase: &str) -> Result<Value, TrpcError> {
    if passphrase.len() < MIN_PASSPHRASE_LENGTH {
        return Err(TrpcError::bad_request(format!(
            "Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long"
        )));
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(json_str.as_bytes())
        .map_err(|_| TrpcError::bad_request("Failed to compress bundle"))?;
    let compressed = encoder
        .finish()
        .map_err(|_| TrpcError::bad_request("Failed to finish bundle compression"))?;

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);

    let key = derive_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| TrpcError::bad_request("Failed to initialize cipher"))?;
    let ciphertext_with_tag = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &compressed,
                aad: AAD,
            },
        )
        .map_err(|_| TrpcError::bad_request("Failed to encrypt bundle"))?;

    // aes-gcm appends the 16-byte auth tag at the end.
    let split = ciphertext_with_tag.len().saturating_sub(16);
    let (data, tag) = ciphertext_with_tag.split_at(split);

    Ok(json!({
        "kdf": { "salt": BASE64.encode(salt) },
        "iv": BASE64.encode(iv),
        "tag": BASE64.encode(tag),
        "data": BASE64.encode(data),
    }))
}

fn decrypt_bundle_envelope(bundle: &str, passphrase: &str) -> Result<(String, Value), TrpcError> {
    if bundle.len() > MAX_BUNDLE_BYTES {
        return Err(TrpcError::bad_request("Bundle exceeds maximum allowed size"));
    }
    if passphrase.len() < MIN_PASSPHRASE_LENGTH {
        return Err(TrpcError::bad_request(format!(
            "Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long"
        )));
    }

    let envelope: Value = serde_json::from_str(bundle)
        .map_err(|_| TrpcError::bad_request("Corrupted bundle: invalid JSON"))?;

    let format = envelope.get("format").and_then(Value::as_str);
    if format != Some(BUNDLE_FORMAT) {
        return Err(TrpcError::bad_request("Unsupported bundle format"));
    }

    let version = envelope
        .get("formatVersion")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if version < 1 {
        return Err(TrpcError::bad_request("Invalid bundle formatVersion"));
    }

    let exported_at = envelope
        .get("exportedAt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let salt_b64 = envelope
        .get("kdf")
        .and_then(|k| k.get("salt"))
        .and_then(Value::as_str)
        .ok_or_else(|| TrpcError::bad_request("Corrupted bundle: missing kdf.salt"))?;
    let iv_b64 = envelope
        .get("iv")
        .and_then(Value::as_str)
        .ok_or_else(|| TrpcError::bad_request("Corrupted bundle: missing iv"))?;
    let tag_b64 = envelope
        .get("tag")
        .and_then(Value::as_str)
        .ok_or_else(|| TrpcError::bad_request("Corrupted bundle: missing tag"))?;
    let data_b64 = envelope
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| TrpcError::bad_request("Corrupted bundle: missing data"))?;

    let salt = BASE64
        .decode(salt_b64)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;
    let iv = BASE64
        .decode(iv_b64)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;
    let tag = BASE64
        .decode(tag_b64)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;
    let data = BASE64
        .decode(data_b64)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;

    if iv.len() != 12 || tag.len() != 16 {
        return Err(TrpcError::bad_request(
            "Failed to decrypt: wrong passphrase or corrupted bundle",
        ));
    }

    let key = derive_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;

    let mut combined = Vec::with_capacity(data.len() + tag.len());
    combined.extend_from_slice(&data);
    combined.extend_from_slice(&tag);

    let compressed = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &combined,
                aad: AAD,
            },
        )
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;

    let mut decoder = GzDecoder::new(&compressed[..]).take((MAX_BUNDLE_BYTES + 1) as u64);
    let mut json_bytes = Vec::new();
    decoder
        .read_to_end(&mut json_bytes)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt: wrong passphrase or corrupted bundle"))?;
    if json_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(TrpcError::bad_request("Decompressed bundle exceeds size limit"));
    }

    let payload: Value = serde_json::from_slice(&json_bytes)
        .map_err(|_| TrpcError::bad_request("Invalid bundle payload JSON"))?;

    validate_payload(&payload)?;
    Ok((exported_at, payload))
}

fn is_valid_app_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn validate_payload(payload: &Value) -> Result<(), TrpcError> {
    if !payload.get("project").is_some_and(Value::is_object) {
        return Err(TrpcError::bad_request("Bundle missing project object"));
    }
    let envs = payload
        .get("environments")
        .and_then(Value::as_array)
        .ok_or_else(|| TrpcError::bad_request("Bundle missing environments array"))?;
    if envs.len() > MAX_ENVIRONMENTS {
        return Err(TrpcError::bad_request(format!(
            "Bundle contains too many environments (max {MAX_ENVIRONMENTS})"
        )));
    }
    let services = payload
        .get("services")
        .and_then(Value::as_array)
        .ok_or_else(|| TrpcError::bad_request("Bundle missing services array"))?;
    if services.len() > MAX_SERVICES {
        return Err(TrpcError::bad_request(format!(
            "Bundle contains too many services (max {MAX_SERVICES})"
        )));
    }

    for svc in services {
        let kind = svc.get("kind").and_then(Value::as_str).unwrap_or("");
        if !matches!(
            kind,
            "application" | "compose" | "postgres" | "mysql" | "mariadb" | "mongo" | "redis" | "libsql"
        ) {
            return Err(TrpcError::bad_request(format!("Invalid service kind: {kind}")));
        }
        let app_name = svc.get("appName").and_then(Value::as_str).unwrap_or("");
        if !is_valid_app_name(app_name) {
            return Err(TrpcError::bad_request(format!(
                "Invalid service appName in bundle: {app_name}"
            )));
        }
    }

    Ok(())
}

fn strip_foreign_fields(mut obj: Map<String, Value>) -> Value {
    for field in DROPPED_FIELDS {
        obj.remove(*field);
    }
    Value::Object(obj)
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "project".to_owned()
    } else {
        trimmed
    }
}

fn strip_traefik_labels(labels: Option<Value>, allow_traefik: bool) -> Option<Value> {
    if allow_traefik {
        return labels;
    }
    let val = labels?;
    match val {
        Value::Object(map) => {
            let filtered: Map<String, Value> = map
                .into_iter()
                .filter(|(k, _)| !k.to_ascii_lowercase().starts_with("traefik."))
                .collect();
            Some(Value::Object(filtered))
        }
        Value::Array(items) => {
            let filtered: Vec<Value> = items
                .into_iter()
                .filter(|item| {
                    item.as_str()
                        .is_none_or(|s| !s.to_ascii_lowercase().starts_with("traefik."))
                })
                .collect();
            Some(Value::Array(filtered))
        }
        other => Some(other),
    }
}

fn preview_from_payload(exported_at: String, payload: &Value) -> Value {
    let project_name = payload
        .get("project")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("Imported Project");

    let empty = Vec::new();
    let envs = payload
        .get("environments")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let services = payload
        .get("services")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let warnings = payload
        .get("warnings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let env_previews: Vec<Value> = envs
        .iter()
        .map(|env| {
            let env_id = env.get("environmentId").and_then(Value::as_str).unwrap_or("");
            let env_name = env.get("name").and_then(Value::as_str).unwrap_or("");
            let env_services: Vec<Value> = services
                .iter()
                .filter(|s| s.get("environmentId").and_then(Value::as_str) == Some(env_id))
                .map(|s| {
                    json!({
                        "name": s.get("name").and_then(Value::as_str).unwrap_or(""),
                        "type": s.get("kind").and_then(Value::as_str).unwrap_or(""),
                    })
                })
                .collect();
            json!({
                "name": env_name,
                "services": env_services,
            })
        })
        .collect();

    json!({
        "projectName": project_name,
        "exportedAt": exported_at,
        "environments": env_previews,
        "warnings": warnings,
    })
}

async fn load_json_rows(
    pool: &dogploy_db::PgPool,
    sql: &str,
    bind_val: &str,
) -> Result<Vec<Value>, TrpcError> {
    let rows = sqlx::query_scalar::<_, Value>(sql)
        .bind(bind_val)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?;
    Ok(rows)
}

async fn fetch_child_rows(
    pool: &dogploy_db::PgPool,
    table: &str,
    fk_col: &str,
    id: &str,
) -> Result<Vec<Value>, TrpcError> {
    let sql = format!(
        r#"SELECT to_jsonb(t) - 'createdAt' FROM "{table}" t WHERE t."{fk_col}" = $1"#
    );
    load_json_rows(pool, &sql, id).await
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. projectExportImport.export
    {
        let svc = Arc::clone(&services);
        router.register_mutation("projectExportImport.export", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if perms.role != "owner" && perms.role != "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only organization owners and admins can export projects",
                    ));
                }

                let parsed: ExportInput = parse_input(input)?;
                if parsed.passphrase.len() < MIN_PASSPHRASE_LENGTH {
                    return Err(TrpcError::bad_request(format!(
                        "Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long"
                    )));
                }

                let project_row = sqlx::query_scalar::<_, Value>(
                    r#"SELECT to_jsonb(p) FROM "project" p WHERE p."projectId" = $1 AND p."organizationId" = $2 LIMIT 1"#,
                )
                .bind(&parsed.project_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Project not found"))?;

                let project_name = project_row
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("project")
                    .to_owned();

                let tag_rows = sqlx::query(
                    r#"
                    SELECT t."name", t."color"
                    FROM "project_tag" pt
                    INNER JOIN "tag" t ON t."tagId" = pt."tagId"
                    WHERE pt."projectId" = $1 AND t."organizationId" = $2
                    "#,
                )
                .bind(&parsed.project_id)
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let tags: Vec<Value> = tag_rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "name": r.get::<String, _>("name"),
                            "color": r.get::<Option<String>, _>("color"),
                        })
                    })
                    .collect();

                let env_rows = load_json_rows(
                    &svc.pool,
                    r#"SELECT to_jsonb(e) FROM "environment" e WHERE e."projectId" = $1 ORDER BY e."createdAt" ASC"#,
                    &parsed.project_id,
                )
                .await?;

                let filter: Option<HashSet<String>> = parsed
                    .service_ids
                    .map(|ids| ids.into_iter().collect());

                let mut exported_envs = Vec::with_capacity(env_rows.len());
                let mut exported_services = Vec::new();
                let mut warnings = vec![
                    "Backups, scheduled tasks, volume backups, deployments and the data in volumes and databases are not transferred.".to_owned(),
                    "Servers, registries, destinations, git providers, SSH keys, networks and certificates are not transferred; services are created without them.".to_owned(),
                ];

                let service_tables: &[(&str, &str)] = &[
                    ("application", "applicationId"),
                    ("compose", "composeId"),
                    ("postgres", "postgresId"),
                    ("mysql", "mysqlId"),
                    ("mariadb", "mariadbId"),
                    ("mongo", "mongoId"),
                    ("redis", "redisId"),
                    ("libsql", "libsqlId"),
                ];

                for env_val in env_rows {
                    let Some(env_obj) = env_val.as_object().cloned() else {
                        continue;
                    };
                    let env_id = env_obj
                        .get("environmentId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    exported_envs.push(strip_foreign_fields(env_obj));

                    for (kind, id_col) in service_tables {
                        let sql = format!(
                            r#"SELECT to_jsonb(s) FROM "{kind}" s WHERE s."environmentId" = $1"#
                        );
                        let rows = load_json_rows(&svc.pool, &sql, &env_id).await?;
                        for s_val in rows {
                            let Some(s_obj) = s_val.as_object().cloned() else {
                                continue;
                            };
                            let sid = s_obj
                                .get(*id_col)
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            if let Some(ref f) = filter {
                                if !f.contains(&sid) {
                                    continue;
                                }
                            }
                            let svc_name = s_obj
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or(&sid)
                                .to_owned();
                            if ["githubId", "gitlabId", "giteaId", "bitbucketId", "azureDevopsId"]
                                .iter()
                                .any(|k| s_obj.get(*k).is_some_and(|v| !v.is_null()))
                            {
                                warnings.push(format!(
                                    "\"{svc_name}\" uses a connected git provider; reconnect it after importing."
                                ));
                            }
                            let mut cleaned = match strip_foreign_fields(s_obj) {
                                Value::Object(m) => m,
                                _ => continue,
                            };
                            if *kind == "application" {
                                cleaned.insert("domains".into(), Value::Array(fetch_child_rows(&svc.pool, "domain", "applicationId", &sid).await?));
                                cleaned.insert("mounts".into(), Value::Array(fetch_child_rows(&svc.pool, "mount", "applicationId", &sid).await?));
                                cleaned.insert("ports".into(), Value::Array(fetch_child_rows(&svc.pool, "port", "applicationId", &sid).await?));
                                cleaned.insert("redirects".into(), Value::Array(fetch_child_rows(&svc.pool, "redirect", "applicationId", &sid).await?));
                                cleaned.insert("security".into(), Value::Array(fetch_child_rows(&svc.pool, "security", "applicationId", &sid).await?));
                            } else if *kind == "compose" {
                                cleaned.insert("domains".into(), Value::Array(fetch_child_rows(&svc.pool, "domain", "composeId", &sid).await?));
                                cleaned.insert("mounts".into(), Value::Array(fetch_child_rows(&svc.pool, "mount", "composeId", &sid).await?));
                            } else {
                                cleaned.insert("mounts".into(), Value::Array(fetch_child_rows(&svc.pool, "mount", id_col, &sid).await?));
                            }
                            cleaned.insert("kind".into(), Value::String((*kind).to_owned()));
                            exported_services.push(Value::Object(cleaned));
                        }
                    }
                }

                let cleaned_project = match project_row {
                    Value::Object(m) => strip_foreign_fields(m),
                    other => other,
                };

                let payload = json!({
                    "project": cleaned_project,
                    "tags": tags,
                    "environments": exported_envs,
                    "services": exported_services,
                    "warnings": warnings,
                });

                let payload_str = serde_json::to_string(&payload)
                    .map_err(|_| TrpcError::bad_request("Failed to serialize bundle"))?;
                let crypto_fields = encrypt_bundle_payload(&payload_str, &parsed.passphrase)?;
                let exported_at = Utc::now().to_rfc3339();

                let envelope = json!({
                    "format": BUNDLE_FORMAT,
                    "formatVersion": BUNDLE_FORMAT_VERSION,
                    "exportedAt": exported_at,
                    "projectName": project_name,
                    "kdf": crypto_fields["kdf"],
                    "iv": crypto_fields["iv"],
                    "tag": crypto_fields["tag"],
                    "data": crypto_fields["data"],
                });

                let content = serde_json::to_string(&envelope)
                    .map_err(|_| TrpcError::bad_request("Failed to serialize envelope"))?;
                let date_part = &exported_at[..10.min(exported_at.len())];
                let filename = format!("{}-{date_part}{BUNDLE_EXTENSION}", slugify(&project_name));

                Ok(json!({
                    "filename": filename,
                    "content": content,
                }))
            }
        });
    }

    // 2. projectExportImport.importPreview
    {
        let svc = Arc::clone(&services);
        router.register_mutation("projectExportImport.importPreview", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if perms.role != "owner" && perms.role != "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only organization owners and admins can import projects",
                    ));
                }
                require_permission(&perms, "project", "create")?;

                let parsed: ImportPreviewInput = parse_input(input)?;
                let (exported_at, payload) =
                    decrypt_bundle_envelope(&parsed.bundle, &parsed.passphrase)?;

                Ok(preview_from_payload(exported_at, &payload))
            }
        });
    }

    // 3. projectExportImport.import
    {
        let svc = Arc::clone(&services);
        router.register_mutation("projectExportImport.import", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if perms.role != "owner" && perms.role != "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only organization owners and admins can import projects",
                    ));
                }
                require_permission(&perms, "project", "create")?;

                let parsed: ImportInput = parse_input(input)?;

                // Validate optional target serverId belongs to caller's organization.
                let server_id: Option<String> = match parsed.server_id.filter(|s| !s.is_empty()) {
                    Some(sid) => {
                        let exists: Option<String> = sqlx::query_scalar(
                            r#"
                            SELECT "serverId" FROM "server"
                            WHERE "serverId" = $1
                              AND "organizationId" = $2
                              AND "serverType" = 'deploy'
                            LIMIT 1
                            "#,
                        )
                        .bind(&sid)
                        .bind(&org_id)
                        .fetch_optional(&svc.pool)
                        .await
                        .map_err(map_db_err)?;
                        Some(exists.ok_or_else(|| {
                            TrpcError::new(TrpcErrorCode::NotFound, "Server not found")
                        })?)
                    }
                    None => None,
                };

                let (_exported_at, payload) =
                    decrypt_bundle_envelope(&parsed.bundle, &parsed.passphrase)?;

                let allow_traefik = perms.role == "owner" || perms.role == "admin";
                let project_obj = payload
                    .get("project")
                    .and_then(Value::as_object)
                    .ok_or_else(|| TrpcError::bad_request("Bundle missing project"))?;

                let new_project_id = generate_id();
                let project_name = project_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Imported Project")
                    .to_owned();
                let project_desc = project_obj.get("description").and_then(Value::as_str);
                let project_env = project_obj.get("env").and_then(Value::as_str);
                let now_str = Utc::now().to_rfc3339();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "project" ("projectId", "name", "description", "env", "createdAt", "organizationId", "assignedTo")
                    VALUES ($1, $2, $3, $4, $5, $6, $7)
                    "#,
                )
                .bind(&new_project_id)
                .bind(&project_name)
                .bind(project_desc)
                .bind(project_env)
                .bind(&now_str)
                .bind(&org_id)
                .bind(&session.user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                // Tags (scoped to target org).
                if let Some(tags) = payload.get("tags").and_then(Value::as_array) {
                    for t in tags {
                        let Some(tname) = t.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                            continue;
                        };
                        let tcolor = t.get("color").and_then(Value::as_str);
                        let existing_tag: Option<String> = sqlx::query_scalar(
                            r#"SELECT "tagId" FROM "tag" WHERE "name" = $1 AND "organizationId" = $2 LIMIT 1"#,
                        )
                        .bind(tname)
                        .bind(&org_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(map_db_err)?;

                        let tag_id = match existing_tag {
                            Some(id) => id,
                            None => {
                                let new_tid = generate_id();
                                sqlx::query(
                                    r#"
                                    INSERT INTO "tag" ("tagId", "name", "color", "createdAt", "organizationId")
                                    VALUES ($1, $2, $3, $4, $5)
                                    "#,
                                )
                                .bind(&new_tid)
                                .bind(tname)
                                .bind(tcolor)
                                .bind(&now_str)
                                .bind(&org_id)
                                .execute(&mut *tx)
                                .await
                                .map_err(map_db_err)?;
                                new_tid
                            }
                        };

                        sqlx::query(
                            r#"INSERT INTO "project_tag" ("id", "projectId", "tagId") VALUES ($1, $2, $3)"#,
                        )
                        .bind(generate_id())
                        .bind(&new_project_id)
                        .bind(&tag_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_db_err)?;
                    }
                }

                // Environments (always generate fresh IDs).
                let envs = payload
                    .get("environments")
                    .and_then(Value::as_array)
                    .ok_or_else(|| TrpcError::bad_request("Bundle missing environments"))?;

                let mut env_id_map: HashMap<String, String> = HashMap::new();
                for env in envs {
                    let old_env_id = env
                        .get("environmentId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let new_env_id = generate_id();
                    let env_name = env.get("name").and_then(Value::as_str).unwrap_or("production");
                    let env_desc = env.get("description").and_then(Value::as_str);
                    let env_vars = env.get("env").and_then(Value::as_str);
                    let is_default = env
                        .get("isDefault")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);

                    sqlx::query(
                        r#"
                        INSERT INTO "environment" ("environmentId", "name", "description", "env", "isDefault", "createdAt", "projectId", "assignedTo")
                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                        "#,
                    )
                    .bind(&new_env_id)
                    .bind(env_name)
                    .bind(env_desc)
                    .bind(env_vars)
                    .bind(is_default)
                    .bind(&now_str)
                    .bind(&new_project_id)
                    .bind(&session.user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    env_id_map.insert(old_env_id, new_env_id);
                }

                // Services (always generate fresh IDs, never reuse foreign org references).
                let services_arr = payload
                    .get("services")
                    .and_then(Value::as_array)
                    .ok_or_else(|| TrpcError::bad_request("Bundle missing services"))?;

                let mut services_created = 0usize;
                for s in services_arr {
                    let kind = s.get("kind").and_then(Value::as_str).unwrap_or("");
                    let old_env_id = s
                        .get("environmentId")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let Some(new_env_id) = env_id_map.get(old_env_id) else {
                        return Err(TrpcError::bad_request(
                            "Bundle service references an unknown environmentId",
                        ));
                    };

                    let new_svc_id = generate_id();
                    let name = s.get("name").and_then(Value::as_str).unwrap_or("service");
                    let suffix = &generate_id()[..6];
                    let base_app_name = s.get("appName").and_then(Value::as_str).unwrap_or("svc");
                    let app_name = format!("{base_app_name}-{suffix}");
                    let description = s.get("description").and_then(Value::as_str);
                    let env_vars = s.get("env").and_then(Value::as_str);
                    let labels_swarm = strip_traefik_labels(
                        s.get("labelsSwarm").cloned(),
                        allow_traefik,
                    );

                    match kind {
                        "application" => {
                            let command = s.get("command").and_then(Value::as_str);
                            let docker_image = s.get("dockerImage").and_then(Value::as_str);
                            let source_type = s
                                .get("sourceType")
                                .and_then(Value::as_str)
                                .unwrap_or("docker");
                            let build_type = s
                                .get("buildType")
                                .and_then(Value::as_str)
                                .unwrap_or("nixpacks");
                            sqlx::query(
                                r#"
                                INSERT INTO "application" (
                                    "applicationId", "name", "appName", "description", "env",
                                    "command", "dockerImage", "sourceType", "buildType",
                                    "labelsSwarm", "createdAt", "environmentId", "assignedTo", "serverId"
                                )
                                VALUES ($1, $2, $3, $4, $5, $6, $7, $8::"sourceType", $9::"buildType", $10, $11, $12, $13, $14)
                                "#,
                            )
                            .bind(&new_svc_id)
                            .bind(name)
                            .bind(&app_name)
                            .bind(description)
                            .bind(env_vars)
                            .bind(command)
                            .bind(docker_image)
                            .bind(source_type)
                            .bind(build_type)
                            .bind(labels_swarm)
                            .bind(&now_str)
                            .bind(new_env_id)
                            .bind(&session.user_id)
                            .bind(&server_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_db_err)?;

                            // Child domains (fresh IDs).
                            if let Some(domains) = s.get("domains").and_then(Value::as_array) {
                                for d in domains {
                                    let host = d.get("host").and_then(Value::as_str).unwrap_or("");
                                    if host.is_empty() {
                                        continue;
                                    }
                                    sqlx::query(
                                        r#"
                                        INSERT INTO "domain" (
                                            "domainId", "host", "https", "port", "path",
                                            "createdAt", "applicationId", "certificateType"
                                        )
                                        VALUES ($1, $2, $3, $4, $5, $6, $7, 'none'::"certificateType")
                                        "#,
                                    )
                                    .bind(generate_id())
                                    .bind(host)
                                    .bind(d.get("https").and_then(Value::as_bool).unwrap_or(false))
                                    .bind(d.get("port").and_then(Value::as_i64).map(|v| v as i32))
                                    .bind(d.get("path").and_then(Value::as_str).unwrap_or("/"))
                                    .bind(&now_str)
                                    .bind(&new_svc_id)
                                    .execute(&mut *tx)
                                    .await
                                    .map_err(map_db_err)?;
                                }
                            }
                            // Child ports (fresh IDs).
                            if let Some(ports) = s.get("ports").and_then(Value::as_array) {
                                for p in ports {
                                    let published = p.get("publishedPort").and_then(Value::as_i64).unwrap_or(0) as i32;
                                    let target = p.get("targetPort").and_then(Value::as_i64).unwrap_or(0) as i32;
                                    if published <= 0 || target <= 0 {
                                        continue;
                                    }
                                    sqlx::query(
                                        r#"
                                        INSERT INTO "port" ("portId", "publishedPort", "targetPort", "protocol", "publishMode", "applicationId")
                                        VALUES ($1, $2, $3, 'tcp'::"protocolType", 'ingress'::"publishModeType", $4)
                                        "#,
                                    )
                                    .bind(generate_id())
                                    .bind(published)
                                    .bind(target)
                                    .bind(&new_svc_id)
                                    .execute(&mut *tx)
                                    .await
                                    .map_err(map_db_err)?;
                                }
                            }
                            // Child redirects (fresh IDs).
                            if let Some(redirects) = s.get("redirects").and_then(Value::as_array) {
                                for r in redirects {
                                    let regex = r.get("regex").and_then(Value::as_str).unwrap_or("");
                                    let replacement = r.get("replacement").and_then(Value::as_str).unwrap_or("");
                                    if regex.is_empty() || replacement.is_empty() {
                                        continue;
                                    }
                                    sqlx::query(
                                        r#"
                                        INSERT INTO "redirect" ("redirectId", "regex", "replacement", "permanent", "createdAt", "applicationId")
                                        VALUES ($1, $2, $3, $4, $5, $6)
                                        "#,
                                    )
                                    .bind(generate_id())
                                    .bind(regex)
                                    .bind(replacement)
                                    .bind(r.get("permanent").and_then(Value::as_bool).unwrap_or(false))
                                    .bind(&now_str)
                                    .bind(&new_svc_id)
                                    .execute(&mut *tx)
                                    .await
                                    .map_err(map_db_err)?;
                                }
                            }
                        }
                        "compose" => {
                            let compose_file = s
                                .get("composeFile")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            sqlx::query(
                                r#"
                                INSERT INTO "compose" (
                                    "composeId", "name", "appName", "description", "env",
                                    "composeFile", "sourceType", "composeType",
                                    "createdAt", "environmentId", "assignedTo", "serverId"
                                )
                                VALUES ($1, $2, $3, $4, $5, $6, 'raw'::"sourceTypeCompose", 'docker-compose'::"composeType", $7, $8, $9, $10)
                                "#,
                            )
                            .bind(&new_svc_id)
                            .bind(name)
                            .bind(&app_name)
                            .bind(description)
                            .bind(env_vars)
                            .bind(compose_file)
                            .bind(&now_str)
                            .bind(new_env_id)
                            .bind(&session.user_id)
                            .bind(&server_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_db_err)?;
                        }
                        "postgres" | "mysql" | "mariadb" => {
                            let id_col = format!("{kind}Id");
                            let db_name = s.get("databaseName").and_then(Value::as_str).unwrap_or("app");
                            let db_user = s.get("databaseUser").and_then(Value::as_str).unwrap_or("app");
                            let db_pass = s.get("databasePassword").and_then(Value::as_str).unwrap_or("");
                            let docker_image = s
                                .get("dockerImage")
                                .and_then(Value::as_str)
                                .unwrap_or(match kind {
                                    "postgres" => "postgres:16",
                                    "mysql" => "mysql:8",
                                    _ => "mariadb:11",
                                });
                            if kind == "postgres" {
                                sqlx::query(
                                    r#"
                                    INSERT INTO "postgres" (
                                        "postgresId", "name", "appName", "description",
                                        "databaseName", "databaseUser", "databasePassword",
                                        "dockerImage", "env", "createdAt", "environmentId", "assignedTo", "serverId"
                                    )
                                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                                    "#,
                                )
                                .bind(&new_svc_id)
                                .bind(name)
                                .bind(&app_name)
                                .bind(description)
                                .bind(db_name)
                                .bind(db_user)
                                .bind(db_pass)
                                .bind(docker_image)
                                .bind(env_vars)
                                .bind(&now_str)
                                .bind(new_env_id)
                                .bind(&session.user_id)
                                .bind(&server_id)
                                .execute(&mut *tx)
                                .await
                                .map_err(map_db_err)?;
                            } else {
                                let root_pass = s.get("rootPassword").and_then(Value::as_str).unwrap_or("");
                                let sql = format!(
                                    r#"
                                    INSERT INTO "{kind}" (
                                        "{id_col}", "name", "appName", "description",
                                        "databaseName", "databaseUser", "databasePassword", "rootPassword",
                                        "dockerImage", "env", "createdAt", "environmentId", "assignedTo", "serverId"
                                    )
                                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                                    "#
                                );
                                sqlx::query(&sql)
                                    .bind(&new_svc_id)
                                    .bind(name)
                                    .bind(&app_name)
                                    .bind(description)
                                    .bind(db_name)
                                    .bind(db_user)
                                    .bind(db_pass)
                                    .bind(root_pass)
                                    .bind(docker_image)
                                    .bind(env_vars)
                                    .bind(&now_str)
                                    .bind(new_env_id)
                                    .bind(&session.user_id)
                                    .bind(&server_id)
                                    .execute(&mut *tx)
                                    .await
                                    .map_err(map_db_err)?;
                            }
                        }
                        "mongo" => {
                            let db_user = s.get("databaseUser").and_then(Value::as_str).unwrap_or("mongo");
                            let db_pass = s.get("databasePassword").and_then(Value::as_str).unwrap_or("");
                            let docker_image = s.get("dockerImage").and_then(Value::as_str).unwrap_or("mongo:7");
                            sqlx::query(
                                r#"
                                INSERT INTO "mongo" (
                                    "mongoId", "name", "appName", "description",
                                    "databaseUser", "databasePassword", "dockerImage",
                                    "env", "createdAt", "environmentId", "assignedTo", "serverId"
                                )
                                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                                "#,
                            )
                            .bind(&new_svc_id)
                            .bind(name)
                            .bind(&app_name)
                            .bind(description)
                            .bind(db_user)
                            .bind(db_pass)
                            .bind(docker_image)
                            .bind(env_vars)
                            .bind(&now_str)
                            .bind(new_env_id)
                            .bind(&session.user_id)
                            .bind(&server_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_db_err)?;
                        }
                        "redis" => {
                            let password = s.get("password").and_then(Value::as_str).unwrap_or("");
                            let docker_image = s.get("dockerImage").and_then(Value::as_str).unwrap_or("redis:7");
                            sqlx::query(
                                r#"
                                INSERT INTO "redis" (
                                    "redisId", "name", "appName", "description",
                                    "password", "dockerImage", "env",
                                    "createdAt", "environmentId", "assignedTo", "serverId"
                                )
                                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                                "#,
                            )
                            .bind(&new_svc_id)
                            .bind(name)
                            .bind(&app_name)
                            .bind(description)
                            .bind(password)
                            .bind(docker_image)
                            .bind(env_vars)
                            .bind(&now_str)
                            .bind(new_env_id)
                            .bind(&session.user_id)
                            .bind(&server_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_db_err)?;
                        }
                        "libsql" => {
                            let db_user = s.get("databaseUser").and_then(Value::as_str).unwrap_or("libsql");
                            let db_pass = s.get("databasePassword").and_then(Value::as_str).unwrap_or("");
                            let docker_image = s
                                .get("dockerImage")
                                .and_then(Value::as_str)
                                .unwrap_or("ghcr.io/tursodatabase/libsql-server:latest");
                            sqlx::query(
                                r#"
                                INSERT INTO "libsql" (
                                    "libsqlId", "name", "appName", "description",
                                    "databaseUser", "databasePassword", "dockerImage",
                                    "env", "createdAt", "environmentId", "assignedTo", "serverId"
                                )
                                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                                "#,
                            )
                            .bind(&new_svc_id)
                            .bind(name)
                            .bind(&app_name)
                            .bind(description)
                            .bind(db_user)
                            .bind(db_pass)
                            .bind(docker_image)
                            .bind(env_vars)
                            .bind(&now_str)
                            .bind(new_env_id)
                            .bind(&session.user_id)
                            .bind(&server_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_db_err)?;
                        }
                        _ => continue,
                    }

                    services_created += 1;
                }

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "projectId": new_project_id,
                    "name": project_name,
                    "environmentsCreated": env_id_map.len(),
                    "servicesCreated": services_created,
                }))
            }
        });
    }
}
