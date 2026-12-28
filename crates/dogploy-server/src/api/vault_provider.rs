//! Port of upstream `vaultProvider` tRPC router (7 procedures).
//!
//! Procedures ported:
//! - `vaultProvider.all`
//! - `vaultProvider.one`
//! - `vaultProvider.create`
//! - `vaultProvider.update`
//! - `vaultProvider.remove`
//! - `vaultProvider.testConnection`
//! - `vaultProvider.listSecretNames`
//!
//! Security invariants:
//! - `vault_provider.config` contains credentials/tokens and is encrypted as a
//!   JSON wrapper `{"__enc":"enc:v1:..."}` using `FieldCipher` on every write.
//! - Plaintext AND encrypted secrets are NEVER returned by `all`, `one`, `create`,
//!   `update`, or `remove`. Sensitive fields are replaced with `********` on reads.
//! - On `update` and `testConnection`, masked sensitive fields (`********`) are
//!   merged from the existing stored config only when `providerType` and all
//!   non-sensitive connection settings are unchanged.
//! - Every user-supplied vault URL is validated via
//!   [`crate::api::git_http::validate_outbound_url`] (with `allow_http = true`) on
//!   write and before every outbound request, blocking cloud metadata endpoints
//!   and non-canonical numeric IPv4 forms while allowing LAN/loopback/Tailscale.
//! - All outbound HTTP requests use [`crate::api::git_http::build_http_client`]
//!   with redirects disabled and a 15-second timeout, and log `err.without_url()`.
//! - `create`, `update`, and `remove` enforce `require_sensitive_verification`.
//! - Cross-org lookups/mutations return `NOT_FOUND`.
//! - No DB transaction is held across outbound HTTP calls.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    generate_id, is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, validate_outbound_url};

const VAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const VAULT_SECRET_MASK: &str = "********";
const ENC_WRAPPER_KEY: &str = "__enc";
const MAX_NAME_LEN: usize = 64;
const HASHICORP_MAX_DEPTH: usize = 4;
const HASHICORP_MAX_ENTRIES: usize = 200;
const SCALEWAY_PAGE_SIZE: usize = 100;
const SCALEWAY_MAX_ENTRIES: usize = 500;
const AZURE_MAX_ENTRIES: usize = 200;
const AZURE_API_VERSION: &str = "7.4";
const DOPPLER_API_URL: &str = "https://api.doppler.com/v3/configs/config/secrets/download";

// ---------------------------------------------------------------------------
// Config & input types
// ---------------------------------------------------------------------------

fn default_hashicorp_mount() -> String {
    "secret".to_owned()
}

fn default_infisical_site_url() -> String {
    "https://app.infisical.com".to_owned()
}

fn default_root_path() -> String {
    "/".to_owned()
}

fn default_scaleway_region() -> String {
    "fr-par".to_owned()
}

fn default_scaleway_api_url() -> String {
    "https://api.scaleway.com".to_owned()
}

fn default_phase_api_url() -> String {
    "https://api.phase.dev".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "providerType")]
enum VaultProviderConfig {
    #[serde(rename = "hashicorp")]
    Hashicorp(HashicorpConfig),
    #[serde(rename = "infisical")]
    Infisical(InfisicalConfig),
    #[serde(rename = "aws")]
    Aws(AwsConfig),
    #[serde(rename = "aws-parameter-store")]
    AwsParameterStore(AwsParameterStoreConfig),
    #[serde(rename = "doppler")]
    Doppler(DopplerConfig),
    #[serde(rename = "azure")]
    Azure(AzureConfig),
    #[serde(rename = "scaleway")]
    Scaleway(ScalewayConfig),
    #[serde(rename = "phase")]
    Phase(PhaseConfig),
    #[serde(rename = "onepassword")]
    OnePassword(OnePasswordConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HashicorpConfig {
    url: String,
    token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    namespace: Option<String>,
    #[serde(default = "default_hashicorp_mount")]
    mount: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InfisicalConfig {
    #[serde(default = "default_infisical_site_url")]
    site_url: String,
    client_id: String,
    client_secret: String,
    project_id: String,
    environment_slug: String,
    #[serde(default = "default_root_path")]
    secret_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AwsConfig {
    region: String,
    access_key_id: String,
    secret_access_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AwsParameterStoreConfig {
    region: String,
    access_key_id: String,
    secret_access_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameter_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DopplerConfig {
    service_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AzureConfig {
    vault_uri: String,
    tenant_id: String,
    client_id: String,
    client_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScalewayConfig {
    #[serde(default = "default_scaleway_region")]
    region: String,
    project_id: String,
    secret_key: String,
    #[serde(default = "default_scaleway_api_url")]
    api_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PhaseConfig {
    token: String,
    app_id: String,
    env: String,
    #[serde(default = "default_root_path")]
    path: String,
    #[serde(default = "default_phase_api_url")]
    api_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordConfig {
    service_account_token: String,
    environment_id: String,
}

impl VaultProviderConfig {
    fn provider_type(&self) -> &'static str {
        match self {
            Self::Hashicorp(_) => "hashicorp",
            Self::Infisical(_) => "infisical",
            Self::Aws(_) => "aws",
            Self::AwsParameterStore(_) => "aws-parameter-store",
            Self::Doppler(_) => "doppler",
            Self::Azure(_) => "azure",
            Self::Scaleway(_) => "scaleway",
            Self::Phase(_) => "phase",
            Self::OnePassword(_) => "onepassword",
        }
    }

    fn sensitive_fields(provider_type: &str) -> &'static [&'static str] {
        match provider_type {
            "hashicorp" => &["token"],
            "infisical" => &["clientSecret"],
            "aws" | "aws-parameter-store" => &["secretAccessKey"],
            "doppler" => &["serviceToken"],
            "azure" => &["clientSecret"],
            "scaleway" => &["secretKey"],
            "phase" => &["token"],
            "onepassword" => &["serviceAccountToken"],
            _ => &[],
        }
    }

    fn validate_fields(&self) -> Result<(), TrpcError> {
        let non_empty = |v: &str, field: &str| -> Result<(), TrpcError> {
            if v.trim().is_empty() {
                return Err(TrpcError::bad_request(format!("{field} is required")));
            }
            Ok(())
        };
        match self {
            Self::Hashicorp(c) => {
                non_empty(&c.url, "url")?;
                non_empty(&c.token, "token")?;
                non_empty(&c.mount, "mount")?;
            }
            Self::Infisical(c) => {
                non_empty(&c.site_url, "siteUrl")?;
                non_empty(&c.client_id, "clientId")?;
                non_empty(&c.client_secret, "clientSecret")?;
                non_empty(&c.project_id, "projectId")?;
                non_empty(&c.environment_slug, "environmentSlug")?;
            }
            Self::Aws(c) => {
                non_empty(&c.region, "region")?;
                non_empty(&c.access_key_id, "accessKeyId")?;
                non_empty(&c.secret_access_key, "secretAccessKey")?;
            }
            Self::AwsParameterStore(c) => {
                non_empty(&c.region, "region")?;
                non_empty(&c.access_key_id, "accessKeyId")?;
                non_empty(&c.secret_access_key, "secretAccessKey")?;
                if let Some(p) = &c.parameter_path {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with('/') {
                        return Err(TrpcError::bad_request(
                            "Parameter discovery path must start with /",
                        ));
                    }
                }
            }
            Self::Doppler(c) => {
                non_empty(&c.service_token, "serviceToken")?;
            }
            Self::Azure(c) => {
                non_empty(&c.vault_uri, "vaultUri")?;
                non_empty(&c.tenant_id, "tenantId")?;
                non_empty(&c.client_id, "clientId")?;
                non_empty(&c.client_secret, "clientSecret")?;
            }
            Self::Scaleway(c) => {
                non_empty(&c.region, "region")?;
                non_empty(&c.project_id, "projectId")?;
                non_empty(&c.secret_key, "secretKey")?;
                non_empty(&c.api_url, "apiUrl")?;
            }
            Self::Phase(c) => {
                non_empty(&c.token, "token")?;
                non_empty(&c.app_id, "appId")?;
                non_empty(&c.env, "env")?;
                non_empty(&c.api_url, "apiUrl")?;
            }
            Self::OnePassword(c) => {
                non_empty(&c.service_account_token, "serviceAccountToken")?;
                non_empty(&c.environment_id, "environmentId")?;
            }
        }
        Ok(())
    }

    async fn validate_urls(&self) -> Result<(), TrpcError> {
        let urls: Vec<&str> = match self {
            Self::Hashicorp(c) => vec![c.url.as_str()],
            Self::Infisical(c) => vec![c.site_url.as_str()],
            Self::Aws(c) => c.endpoint.as_deref().into_iter().collect(),
            Self::AwsParameterStore(c) => c.endpoint.as_deref().into_iter().collect(),
            Self::Doppler(_) | Self::OnePassword(_) => vec![],
            Self::Azure(c) => vec![c.vault_uri.as_str()],
            Self::Scaleway(c) => vec![c.api_url.as_str()],
            Self::Phase(c) => vec![c.api_url.as_str()],
        };
        for raw in urls {
            validate_outbound_url(raw.trim(), true).await?;
        }
        Ok(())
    }

    fn masked_value(&self) -> Value {
        let mut val = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            for field in Self::sensitive_fields(self.provider_type()) {
                if let Some(v) = obj.get_mut(*field) {
                    if v.as_str().is_some_and(|s| !s.is_empty()) {
                        *v = json!(VAULT_SECRET_MASK);
                    }
                }
            }
        }
        val
    }
}

fn merge_vault_config(
    incoming: VaultProviderConfig,
    existing: &VaultProviderConfig,
) -> Result<VaultProviderConfig, TrpcError> {
    let mut merged = serde_json::to_value(&incoming)
        .map_err(|_| TrpcError::bad_request("Invalid vault config"))?;
    let previous = serde_json::to_value(existing)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Stored config error"))?;

    let (Some(merged_obj), Some(prev_obj)) = (merged.as_object_mut(), previous.as_object()) else {
        return Err(TrpcError::bad_request("Invalid vault config"));
    };

    let sensitive = VaultProviderConfig::sensitive_fields(incoming.provider_type());
    let mut restored = false;

    for field in sensitive {
        if merged_obj.get(*field).and_then(Value::as_str) == Some(VAULT_SECRET_MASK) {
            if incoming.provider_type() != existing.provider_type() {
                return Err(TrpcError::bad_request(
                    "Credentials must be re-entered when changing the provider type",
                ));
            }
            if let Some(prev_val) = prev_obj.get(*field) {
                merged_obj.insert((*field).to_owned(), prev_val.clone());
                restored = true;
            }
        }
    }

    if restored {
        let mut all_keys = BTreeSet::new();
        all_keys.extend(merged_obj.keys().cloned());
        all_keys.extend(prev_obj.keys().cloned());
        for key in all_keys {
            if sensitive.contains(&key.as_str()) {
                continue;
            }
            let a = merged_obj.get(&key).unwrap_or(&Value::Null);
            let b = prev_obj.get(&key).unwrap_or(&Value::Null);
            if a != b {
                return Err(TrpcError::bad_request(
                    "Credentials must be re-entered when changing the connection settings",
                ));
            }
        }
    }

    serde_json::from_value(merged)
        .map_err(|e| TrpcError::bad_request(format!("Invalid vault config: {e}")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultProviderAssignment {
    project_id: String,
    #[serde(default)]
    environment_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    config: VaultProviderConfig,
    #[serde(default)]
    assignments: Vec<VaultProviderAssignment>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInput {
    vault_provider_id: String,
    name: String,
    config: VaultProviderConfig,
    #[serde(default)]
    assignments: Vec<VaultProviderAssignment>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdInput {
    vault_provider_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestConnectionInput {
    #[serde(default)]
    vault_provider_id: Option<String>,
    #[serde(default)]
    config: Option<VaultProviderConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListSecretNamesInput {
    vault_provider_id: String,
    project_id: String,
    #[serde(default)]
    environment_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Validation & crypto helpers
// ---------------------------------------------------------------------------

fn validate_provider_name(name: &str) -> Result<String, TrpcError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        return Err(TrpcError::bad_request(format!(
            "Name must be between 1 and {MAX_NAME_LEN} characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TrpcError::bad_request(
            "Name can only contain letters, numbers, dashes and underscores",
        ));
    }
    Ok(trimmed.to_owned())
}

fn encrypt_config(
    services: &AppServices,
    config: &VaultProviderConfig,
) -> Result<Value, TrpcError> {
    let plaintext = serde_json::to_string(config).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to serialize vault config",
        )
    })?;
    let ciphertext = services.cipher.encrypt(&plaintext).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt vault config",
        )
    })?;
    Ok(json!({ ENC_WRAPPER_KEY: ciphertext }))
}

fn decrypt_config(services: &AppServices, stored: &Value) -> Result<VaultProviderConfig, TrpcError> {
    let json_val = match stored
        .as_object()
        .and_then(|o| o.get(ENC_WRAPPER_KEY))
        .and_then(Value::as_str)
    {
        Some(enc) => {
            let decrypted = services.cipher.decrypt(enc).map_err(|_| {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to decrypt vault config",
                )
            })?;
            serde_json::from_str::<Value>(&decrypted).map_err(|_| {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to parse decrypted vault config",
                )
            })?
        }
        None => stored.clone(),
    };

    serde_json::from_value(json_val).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Invalid stored vault config",
        )
    })
}

fn parse_assignments(raw: &Value) -> Vec<VaultProviderAssignment> {
    serde_json::from_value(raw.clone()).unwrap_or_default()
}

fn map_unique_name_err(err: sqlx::Error, name: &str) -> TrpcError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some("23505")
            && db_err
                .constraint()
                .is_some_and(|c| c.contains("vault_provider_org_name_idx"))
        {
            return TrpcError::new(
                TrpcErrorCode::Conflict,
                format!("A vault provider named \"{name}\" already exists in this organization"),
            );
        }
    }
    map_db_err(err)
}

fn row_to_masked_json(services: &AppServices, row: &PgRow) -> Result<Value, TrpcError> {
    let raw_config: Value = row.try_get("config").map_err(map_db_err)?;
    let config = decrypt_config(services, &raw_config)?;
    let assignments: Value = row.try_get("assignments").map_err(map_db_err)?;
    Ok(json!({
        "vaultProviderId": row.try_get::<String, _>("vaultProviderId").map_err(map_db_err)?,
        "name": row.try_get::<String, _>("name").map_err(map_db_err)?,
        "providerType": row.try_get::<String, _>("providerType").map_err(map_db_err)?,
        "config": config.masked_value(),
        "assignments": assignments,
        "organizationId": row.try_get::<String, _>("organizationId").map_err(map_db_err)?,
        "createdAt": row.try_get::<String, _>("createdAt").map_err(map_db_err)?,
    }))
}

struct LoadedProvider {
    vault_provider_id: String,
    name: String,
    config: VaultProviderConfig,
    assignments: Vec<VaultProviderAssignment>,
}

async fn load_provider_in_org(
    services: &AppServices,
    vault_provider_id: &str,
    org_id: &str,
) -> Result<LoadedProvider, TrpcError> {
    let row = sqlx::query(
        r#"SELECT "vaultProviderId", "name", "providerType"::text AS "providerType", "config", "assignments", "organizationId", "createdAt"
           FROM "vault_provider"
           WHERE "vaultProviderId" = $1 AND "organizationId" = $2
           LIMIT 1"#,
    )
    .bind(vault_provider_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Vault provider not found",
        ));
    };

    let raw_config: Value = row.try_get("config").map_err(map_db_err)?;
    let raw_assignments: Value = row.try_get("assignments").map_err(map_db_err)?;
    Ok(LoadedProvider {
        vault_provider_id: row.try_get("vaultProviderId").map_err(map_db_err)?,
        name: row.try_get("name").map_err(map_db_err)?,
        config: decrypt_config(services, &raw_config)?,
        assignments: parse_assignments(&raw_assignments),
    })
}

async fn sanitize_assignments(
    services: &AppServices,
    assignments: &[VaultProviderAssignment],
    org_id: &str,
) -> Result<Vec<VaultProviderAssignment>, TrpcError> {
    if assignments.is_empty() {
        return Ok(vec![]);
    }
    let rows = sqlx::query(
        r#"SELECT p."projectId", e."environmentId"
           FROM "project" p
           LEFT JOIN "environment" e ON e."projectId" = p."projectId"
           WHERE p."organizationId" = $1"#,
    )
    .bind(org_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mut project_envs: HashMap<String, BTreeSet<String>> = HashMap::new();
    for row in rows {
        let project_id: String = row.try_get("projectId").map_err(map_db_err)?;
        let env_id: Option<String> = row.try_get("environmentId").map_err(map_db_err)?;
        let set = project_envs.entry(project_id).or_default();
        if let Some(id) = env_id {
            set.insert(id);
        }
    }

    let mut out = Vec::new();
    for a in assignments {
        let Some(env_set) = project_envs.get(&a.project_id) else {
            continue;
        };
        let kept: Vec<String> = a
            .environment_ids
            .iter()
            .filter(|id| env_set.contains(*id))
            .cloned()
            .collect();
        if !a.environment_ids.is_empty() && kept.is_empty() {
            continue;
        }
        out.push(VaultProviderAssignment {
            project_id: a.project_id.clone(),
            environment_ids: kept,
        });
    }
    Ok(out)
}

fn is_vault_provider_assigned(
    assignments: &[VaultProviderAssignment],
    project_id: &str,
    environment_id: Option<&str>,
) -> bool {
    let Some(a) = assignments.iter().find(|a| a.project_id == project_id) else {
        return false;
    };
    if a.environment_ids.is_empty() {
        return true;
    }
    match environment_id {
        Some(env_id) => a.environment_ids.iter().any(|id| id == env_id),
        None => false,
    }
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_slash_path(path: &str) -> String {
    path.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

// ---------------------------------------------------------------------------
// Outbound vault HTTP operations
// ---------------------------------------------------------------------------

async fn test_vault_connection(config: &VaultProviderConfig) -> Result<(), TrpcError> {
    config.validate_urls().await?;
    let client = build_http_client(VAULT_REQUEST_TIMEOUT)?;

    match config {
        VaultProviderConfig::Hashicorp(c) => test_hashicorp(&client, c).await,
        VaultProviderConfig::Infisical(c) => {
            let _ = fetch_infisical_secrets(&client, c).await?;
            Ok(())
        }
        VaultProviderConfig::Doppler(c) => {
            let _ = fetch_doppler_secrets(&client, c).await?;
            Ok(())
        }
        VaultProviderConfig::Phase(c) => test_phase(&client, c).await,
        VaultProviderConfig::Scaleway(c) => test_scaleway(&client, c).await,
        VaultProviderConfig::Azure(c) => test_azure(&client, c).await,
        VaultProviderConfig::Aws(_) | VaultProviderConfig::AwsParameterStore(_) => {
            Err(TrpcError::bad_request(
                "AWS vault connection test is not yet supported in this runtime",
            ))
        }
        VaultProviderConfig::OnePassword(_) => Err(TrpcError::bad_request(
            "1Password vault integration is not yet supported in this runtime",
        )),
    }
}

async fn list_vault_secret_names(config: &VaultProviderConfig) -> Vec<String> {
    if config.validate_urls().await.is_err() {
        return vec![];
    }
    let Ok(client) = build_http_client(VAULT_REQUEST_TIMEOUT) else {
        return vec![];
    };

    let result = match config {
        VaultProviderConfig::Hashicorp(c) => list_hashicorp_secret_names(&client, c).await,
        VaultProviderConfig::Infisical(c) => fetch_infisical_secrets(&client, c).await,
        VaultProviderConfig::Doppler(c) => fetch_doppler_secrets(&client, c).await,
        VaultProviderConfig::Phase(c) => fetch_phase_secrets(&client, c).await,
        VaultProviderConfig::Scaleway(c) => list_scaleway_secret_names(&client, c).await,
        VaultProviderConfig::Azure(c) => list_azure_secret_names(&client, c).await,
        VaultProviderConfig::Aws(_)
        | VaultProviderConfig::AwsParameterStore(_)
        | VaultProviderConfig::OnePassword(_) => return vec![],
    };

    result.unwrap_or_default()
}

fn log_reqwest_err(provider: &str, err: reqwest::Error) {
    tracing::warn!(provider, error = %err.without_url(), "vault HTTP request failed");
}

async fn test_hashicorp(client: &Client, c: &HashicorpConfig) -> Result<(), TrpcError> {
    let url = format!("{}/v1/auth/token/lookup-self", c.url.trim_end_matches('/'));
    validate_outbound_url(&url, true).await?;

    let mut req = client.get(&url).header("X-Vault-Token", &c.token);
    if let Some(ns) = c.namespace.as_deref().filter(|s| !s.is_empty()) {
        req = req.header("X-Vault-Namespace", ns);
    }

    let resp = req.send().await.map_err(|err| {
        log_reqwest_err("hashicorp", err);
        TrpcError::bad_request("HashiCorp Vault: connection failed")
    })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "HashiCorp Vault: token validation failed (status {})",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn list_hashicorp_secret_names(
    client: &Client,
    c: &HashicorpConfig,
) -> Result<Vec<String>, TrpcError> {
    let base = c.url.trim_end_matches('/');
    let mount = percent_encode_segment(&c.mount);
    let mut names = Vec::new();
    let mut stack: Vec<(String, usize)> = vec![(String::new(), 0)];

    while let Some((path, depth)) = stack.pop() {
        if depth > HASHICORP_MAX_DEPTH || names.len() >= HASHICORP_MAX_ENTRIES {
            break;
        }
        let clean = path.trim_end_matches('/');
        let suffix = if clean.is_empty() {
            String::new()
        } else {
            format!("/{}", encode_slash_path(clean))
        };
        let list_url = format!("{base}/v1/{mount}/metadata{suffix}?list=true");
        let mut req = client.get(&list_url).header("X-Vault-Token", &c.token);
        if let Some(ns) = c.namespace.as_deref().filter(|s| !s.is_empty()) {
            req = req.header("X-Vault-Namespace", ns);
        }
        let resp = match req.send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(_) => continue,
            Err(err) => {
                log_reqwest_err("hashicorp", err);
                continue;
            }
        };
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let Some(keys) = body
            .get("data")
            .and_then(|d| d.get("keys"))
            .and_then(Value::as_array)
        else {
            continue;
        };

        for k in keys {
            if names.len() >= HASHICORP_MAX_ENTRIES {
                break;
            }
            let Some(key) = k.as_str() else {
                continue;
            };
            let full_path = format!("{path}{key}");
            if key.ends_with('/') {
                stack.push((full_path, depth + 1));
                continue;
            }
            let data_url = format!("{base}/v1/{mount}/data/{}", encode_slash_path(&full_path));
            let mut dreq = client.get(&data_url).header("X-Vault-Token", &c.token);
            if let Some(ns) = c.namespace.as_deref().filter(|s| !s.is_empty()) {
                dreq = dreq.header("X-Vault-Namespace", ns);
            }
            let field_names: Vec<String> = match dreq.send().await {
                Ok(dr) if dr.status().is_success() => dr
                    .json::<Value>()
                    .await
                    .ok()
                    .and_then(|b| {
                        b.get("data")
                            .and_then(|d| d.get("data"))
                            .and_then(Value::as_object)
                            .map(|m| m.keys().cloned().collect())
                    })
                    .unwrap_or_default(),
                Ok(_) => vec![],
                Err(err) => {
                    log_reqwest_err("hashicorp", err);
                    vec![]
                }
            };
            if field_names.is_empty() {
                names.push(full_path);
            } else {
                for field in field_names {
                    names.push(format!("{full_path}:{field}"));
                }
            }
        }
    }

    names.truncate(HASHICORP_MAX_ENTRIES);
    Ok(names)
}

async fn fetch_infisical_secrets(
    client: &Client,
    c: &InfisicalConfig,
) -> Result<Vec<String>, TrpcError> {
    let base = c.site_url.trim_end_matches('/');
    let login_url = format!("{base}/api/v1/auth/universal-auth/login");
    validate_outbound_url(&login_url, true).await?;

    let login_resp = client
        .post(&login_url)
        .json(&json!({
            "clientId": c.client_id,
            "clientSecret": c.client_secret,
        }))
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("infisical", err);
            TrpcError::bad_request("Infisical: connection failed")
        })?;
    if !login_resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Infisical: authentication failed (status {})",
            login_resp.status().as_u16()
        )));
    }
    let login_body: Value = login_resp.json().await.unwrap_or(Value::Null);
    let Some(token) = login_body
        .get("accessToken")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(TrpcError::bad_request("Infisical: no access token returned"));
    };

    let secrets_url = format!("{base}/api/v3/secrets/raw");
    let resp = client
        .get(&secrets_url)
        .bearer_auth(token)
        .query(&[
            ("workspaceId", c.project_id.as_str()),
            ("environment", c.environment_slug.as_str()),
            ("secretPath", c.secret_path.as_str()),
            ("expandSecretReferences", "true"),
            ("include_imports", "true"),
        ])
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("infisical", err);
            TrpcError::bad_request("Infisical: failed to fetch secrets")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Infisical: failed to fetch secrets (status {})",
            resp.status().as_u16()
        )));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    let mut keys = BTreeSet::new();
    if let Some(imports) = body.get("imports").and_then(Value::as_array) {
        for imp in imports {
            if let Some(secrets) = imp.get("secrets").and_then(Value::as_array) {
                for s in secrets {
                    if let Some(k) = s.get("secretKey").and_then(Value::as_str) {
                        keys.insert(k.to_owned());
                    }
                }
            }
        }
    }
    if let Some(secrets) = body.get("secrets").and_then(Value::as_array) {
        for s in secrets {
            if let Some(k) = s.get("secretKey").and_then(Value::as_str) {
                keys.insert(k.to_owned());
            }
        }
    }
    Ok(keys.into_iter().collect())
}

async fn fetch_doppler_secrets(
    client: &Client,
    c: &DopplerConfig,
) -> Result<Vec<String>, TrpcError> {
    validate_outbound_url(DOPPLER_API_URL, false).await?;
    let mut params = vec![("format", "json")];
    if let Some(p) = c.project.as_deref().filter(|s| !s.is_empty()) {
        params.push(("project", p));
    }
    if let Some(cfg) = c.config.as_deref().filter(|s| !s.is_empty()) {
        params.push(("config", cfg));
    }
    let resp = client
        .get(DOPPLER_API_URL)
        .bearer_auth(&c.service_token)
        .header("Accept", "application/json")
        .query(&params)
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("doppler", err);
            TrpcError::bad_request("Doppler: connection failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Doppler: failed to fetch secrets (status {})",
            resp.status().as_u16()
        )));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    Ok(body
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default())
}

fn normalize_phase_token(token: &str) -> String {
    let mut s = token.trim();
    if let Some(rest) = s
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("bearer "))
        .map(|_| &s[7..])
    {
        s = rest.trim_start();
    }
    if let Some(rest) = s
        .get(..15)
        .filter(|p| p.eq_ignore_ascii_case("serviceaccount "))
        .map(|_| &s[15..])
    {
        s = rest.trim_start();
    }
    s.to_owned()
}

async fn test_phase(client: &Client, c: &PhaseConfig) -> Result<(), TrpcError> {
    let base = c.api_url.trim_end_matches('/');
    let app_url = format!("{base}/v1/apps/{}/", percent_encode_segment(&c.app_id));
    validate_outbound_url(&app_url, true).await?;

    let token = normalize_phase_token(&c.token);
    let resp = client
        .get(&app_url)
        .header("Authorization", format!("Bearer ServiceAccount {token}"))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("phase", err);
            TrpcError::bad_request("Phase: connection failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Phase: authentication failed (status {})",
            resp.status().as_u16()
        )));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if body.get("sseEnabled").and_then(Value::as_bool) == Some(false) {
        return Err(TrpcError::bad_request(
            "Phase: enable Server-side Encryption (SSE) on this Phase App to use the REST secrets API",
        ));
    }
    let _ = fetch_phase_secrets(client, c).await?;
    Ok(())
}

async fn fetch_phase_secrets(client: &Client, c: &PhaseConfig) -> Result<Vec<String>, TrpcError> {
    let base = c.api_url.trim_end_matches('/');
    let url = format!("{base}/v1/secrets/");
    validate_outbound_url(&url, true).await?;

    let token = normalize_phase_token(&c.token);
    let path = if c.path.is_empty() {
        "/"
    } else {
        c.path.as_str()
    };
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer ServiceAccount {token}"))
        .header("Accept", "application/json")
        .query(&[
            ("app_id", c.app_id.as_str()),
            ("env", c.env.as_str()),
            ("path", path),
        ])
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("phase", err);
            TrpcError::bad_request("Phase: failed to fetch secrets")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Phase: request failed (status {})",
            resp.status().as_u16()
        )));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    Ok(body
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("key").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

async fn test_scaleway(client: &Client, c: &ScalewayConfig) -> Result<(), TrpcError> {
    let url = format!(
        "{}/secret-manager/v1beta1/regions/{}/secrets",
        c.api_url.trim_end_matches('/'),
        percent_encode_segment(&c.region),
    );
    validate_outbound_url(&url, true).await?;

    let resp = client
        .get(&url)
        .header("X-Auth-Token", &c.secret_key)
        .header("Accept", "application/json")
        .query(&[("project_id", c.project_id.as_str()), ("page_size", "1")])
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("scaleway", err);
            TrpcError::bad_request("Scaleway Secret Manager: connection failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Scaleway Secret Manager: request failed (status {})",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn list_scaleway_secret_names(
    client: &Client,
    c: &ScalewayConfig,
) -> Result<Vec<String>, TrpcError> {
    let url = format!(
        "{}/secret-manager/v1beta1/regions/{}/secrets",
        c.api_url.trim_end_matches('/'),
        percent_encode_segment(&c.region),
    );
    validate_outbound_url(&url, true).await?;

    let mut names = Vec::new();
    let mut page = 1usize;

    while names.len() < SCALEWAY_MAX_ENTRIES {
        let page_str = page.to_string();
        let page_size_str = SCALEWAY_PAGE_SIZE.to_string();
        let resp = client
            .get(&url)
            .header("X-Auth-Token", &c.secret_key)
            .header("Accept", "application/json")
            .query(&[
                ("project_id", c.project_id.as_str()),
                ("page", page_str.as_str()),
                ("page_size", page_size_str.as_str()),
            ])
            .send()
            .await
            .map_err(|err| {
                log_reqwest_err("scaleway", err);
                TrpcError::bad_request("Scaleway Secret Manager: failed to list secrets")
            })?;
        if !resp.status().is_success() {
            break;
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let Some(secrets) = body.get("secrets").and_then(Value::as_array) else {
            break;
        };
        for s in secrets {
            let Some(name) = s.get("name").and_then(Value::as_str) else {
                continue;
            };
            let folder = s
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("/")
                .trim_matches('/');
            if folder.is_empty() {
                names.push(name.to_owned());
            } else {
                names.push(format!("{folder}/{name}"));
            }
        }
        if secrets.len() < SCALEWAY_PAGE_SIZE {
            break;
        }
        page += 1;
    }

    names.truncate(SCALEWAY_MAX_ENTRIES);
    Ok(names)
}

async fn azure_get_token(client: &Client, c: &AzureConfig) -> Result<String, TrpcError> {
    let url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        percent_encode_segment(&c.tenant_id)
    );
    validate_outbound_url(&url, false).await?;

    let resp = client
        .post(&url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", c.client_id.as_str()),
            ("client_secret", c.client_secret.as_str()),
            ("scope", "https://vault.azure.net/.default"),
        ])
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("azure", err);
            TrpcError::bad_request("Azure Key Vault: authentication failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Azure Key Vault: authentication failed (status {})",
            resp.status().as_u16()
        )));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    body.get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| TrpcError::bad_request("Azure Key Vault: no access token returned"))
}

async fn test_azure(client: &Client, c: &AzureConfig) -> Result<(), TrpcError> {
    let token = azure_get_token(client, c).await?;
    let url = format!(
        "{}/secrets?api-version={AZURE_API_VERSION}&maxresults=1",
        c.vault_uri.trim_end_matches('/')
    );
    validate_outbound_url(&url, true).await?;

    let resp = client
        .get(&url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("azure", err);
            TrpcError::bad_request("Azure Key Vault: connection failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Azure Key Vault: cannot list secrets (status {})",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn list_azure_secret_names(client: &Client, c: &AzureConfig) -> Result<Vec<String>, TrpcError> {
    let token = azure_get_token(client, c).await?;
    let mut names = Vec::new();
    let mut next_url = Some(format!(
        "{}/secrets?api-version={AZURE_API_VERSION}&maxresults=25",
        c.vault_uri.trim_end_matches('/')
    ));

    while let Some(url) = next_url.take() {
        if names.len() >= AZURE_MAX_ENTRIES {
            break;
        }
        validate_outbound_url(&url, true).await?;
        let resp = match client.get(&url).bearer_auth(&token).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(_) => break,
            Err(err) => {
                log_reqwest_err("azure", err);
                break;
            }
        };
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if let Some(items) = body.get("value").and_then(Value::as_array) {
            for item in items {
                if let Some(name) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| id.rsplit('/').next())
                    .filter(|s| !s.is_empty())
                {
                    names.push(name.to_owned());
                }
            }
        }
        next_url = body
            .get("nextLink")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }

    names.truncate(AZURE_MAX_ENTRIES);
    Ok(names)
}

// ---------------------------------------------------------------------------
// Router registration (7 procedures)
// ---------------------------------------------------------------------------

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. vaultProvider.all
    {
        let s = Arc::clone(&services);
        router.register_query("vaultProvider.all", move |_input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "read")?;

                let rows = sqlx::query(
                    r#"SELECT "vaultProviderId", "name", "providerType"::text AS "providerType", "config", "assignments", "organizationId", "createdAt"
                       FROM "vault_provider"
                       WHERE "organizationId" = $1
                       ORDER BY "name" ASC"#,
                )
                .bind(&org_id)
                .fetch_all(&s.pool)
                .await
                .map_err(map_db_err)?;

                let mut out = Vec::with_capacity(rows.len());
                for row in &rows {
                    out.push(row_to_masked_json(&s, row)?);
                }
                Ok(Value::Array(out))
            }
        });
    }

    // 2. vaultProvider.one
    {
        let s = Arc::clone(&services);
        router.register_query("vaultProvider.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "read")?;
                let req: IdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"SELECT "vaultProviderId", "name", "providerType"::text AS "providerType", "config", "assignments", "organizationId", "createdAt"
                       FROM "vault_provider"
                       WHERE "vaultProviderId" = $1 AND "organizationId" = $2
                       LIMIT 1"#,
                )
                .bind(&req.vault_provider_id)
                .bind(&org_id)
                .fetch_optional(&s.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Vault provider not found",
                    ));
                };
                row_to_masked_json(&s, &row)
            }
        });
    }

    // 3. vaultProvider.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("vaultProvider.create", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "create")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: CreateInput = parse_input(input)?;
                let name = validate_provider_name(&req.name)?;
                req.config.validate_fields()?;
                req.config.validate_urls().await?;

                let assignments = sanitize_assignments(&s, &req.assignments, &org_id).await?;
                let assignments_json = serde_json::to_value(&assignments).map_err(|_| {
                    TrpcError::new(TrpcErrorCode::InternalServerError, "Serialization error")
                })?;
                let encrypted_config = encrypt_config(&s, &req.config)?;
                let id = generate_id();
                let now = Utc::now().to_rfc3339();
                let provider_type = req.config.provider_type();

                let row = sqlx::query(
                    r#"INSERT INTO "vault_provider"
                       ("vaultProviderId", "name", "providerType", "config", "assignments", "organizationId", "createdAt")
                       VALUES ($1, $2, $3::"VaultProviderType", $4, $5, $6, $7)
                       RETURNING "vaultProviderId", "name", "providerType"::text AS "providerType", "config", "assignments", "organizationId", "createdAt""#,
                )
                .bind(&id)
                .bind(&name)
                .bind(provider_type)
                .bind(&encrypted_config)
                .bind(&assignments_json)
                .bind(&org_id)
                .bind(&now)
                .fetch_one(&s.pool)
                .await
                .map_err(|e| map_unique_name_err(e, &name))?;

                row_to_masked_json(&s, &row)
            }
        });
    }

    // 4. vaultProvider.update
    {
        let s = Arc::clone(&services);
        router.register_mutation("vaultProvider.update", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: UpdateInput = parse_input(input)?;
                let name = validate_provider_name(&req.name)?;
                let existing =
                    load_provider_in_org(&s, &req.vault_provider_id, &org_id).await?;

                let merged = merge_vault_config(req.config, &existing.config)?;
                merged.validate_fields()?;
                merged.validate_urls().await?;

                let assignments =
                    sanitize_assignments(&s, &req.assignments, &org_id).await?;
                let assignments_json = serde_json::to_value(&assignments).map_err(|_| {
                    TrpcError::new(TrpcErrorCode::InternalServerError, "Serialization error")
                })?;
                let encrypted_config = encrypt_config(&s, &merged)?;
                let provider_type = merged.provider_type();

                let row = sqlx::query(
                    r#"UPDATE "vault_provider"
                       SET "name" = $1, "providerType" = $2::"VaultProviderType", "config" = $3, "assignments" = $4
                       WHERE "vaultProviderId" = $5 AND "organizationId" = $6
                       RETURNING "vaultProviderId", "name", "providerType"::text AS "providerType", "config", "assignments", "organizationId", "createdAt""#,
                )
                .bind(&name)
                .bind(provider_type)
                .bind(&encrypted_config)
                .bind(&assignments_json)
                .bind(&existing.vault_provider_id)
                .bind(&org_id)
                .fetch_optional(&s.pool)
                .await
                .map_err(|e| map_unique_name_err(e, &name))?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Vault provider not found",
                    ));
                };
                row_to_masked_json(&s, &row)
            }
        });
    }

    // 5. vaultProvider.remove
    {
        let s = Arc::clone(&services);
        router.register_mutation("vaultProvider.remove", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "delete")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;
                let req: IdInput = parse_input(input)?;

                let existing =
                    load_provider_in_org(&s, &req.vault_provider_id, &org_id).await?;
                let _ = existing.name;

                let res = sqlx::query(
                    r#"DELETE FROM "vault_provider"
                       WHERE "vaultProviderId" = $1 AND "organizationId" = $2"#,
                )
                .bind(&existing.vault_provider_id)
                .bind(&org_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                if res.rows_affected() == 0 {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Vault provider not found",
                    ));
                }

                Ok(Value::Bool(true))
            }
        });
    }

    // 6. vaultProvider.testConnection
    {
        let s = Arc::clone(&services);
        router.register_mutation("vaultProvider.testConnection", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "create")?;
                let req: TestConnectionInput = parse_input(input)?;

                if req.config.is_none() && req.vault_provider_id.is_none() {
                    return Err(TrpcError::bad_request(
                        "Provide a config or a vaultProviderId to test",
                    ));
                }

                let config = match (req.vault_provider_id, req.config) {
                    (Some(id), Some(incoming)) => {
                        let existing = load_provider_in_org(&s, &id, &org_id).await?;
                        merge_vault_config(incoming, &existing.config)?
                    }
                    (Some(id), None) => {
                        let existing = load_provider_in_org(&s, &id, &org_id).await?;
                        existing.config
                    }
                    (None, Some(incoming)) => incoming,
                    (None, None) => unreachable!(),
                };

                config.validate_fields()?;
                test_vault_connection(&config).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 7. vaultProvider.listSecretNames
    {
        let s = Arc::clone(&services);
        router.register_query("vaultProvider.listSecretNames", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "vaultProvider", "read")?;
                let req: ListSecretNamesInput = parse_input(input)?;

                let provider =
                    load_provider_in_org(&s, &req.vault_provider_id, &org_id).await?;

                let is_priv = perms.role == "owner" || perms.role == "admin";
                if !is_priv
                    && !perms.accessed_projects
                        .iter()
                        .any(|p| p == &req.project_id)
                {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                if !is_vault_provider_assigned(
                    &provider.assignments,
                    &req.project_id,
                    req.environment_id.as_deref(),
                ) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "This vault provider is not enabled for the given project/environment",
                    ));
                }

                let names = list_vault_secret_names(&provider.config).await;
                Ok(serde_json::to_value(names).unwrap_or_else(|_| json!([])))
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_provider_name_rules() {
        assert!(validate_provider_name("my-vault_01").is_ok());
        assert!(validate_provider_name("").is_err());
        assert!(validate_provider_name("bad name").is_err());
        assert!(validate_provider_name("a/b").is_err());
        assert!(validate_provider_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn mask_and_merge_hashicorp_config() {
        let existing = VaultProviderConfig::Hashicorp(HashicorpConfig {
            url: "https://vault.example.com".into(),
            token: "s.real-secret".into(),
            namespace: None,
            mount: "secret".into(),
        });
        let masked = existing.masked_value();
        assert_eq!(masked["token"], VAULT_SECRET_MASK);

        let incoming_same = VaultProviderConfig::Hashicorp(HashicorpConfig {
            url: "https://vault.example.com".into(),
            token: VAULT_SECRET_MASK.into(),
            namespace: None,
            mount: "secret".into(),
        });
        let merged = merge_vault_config(incoming_same, &existing).expect("merge ok");
        match merged {
            VaultProviderConfig::Hashicorp(c) => assert_eq!(c.token, "s.real-secret"),
            _ => panic!("wrong variant"),
        }

        let incoming_changed_url = VaultProviderConfig::Hashicorp(HashicorpConfig {
            url: "https://evil.example.com".into(),
            token: VAULT_SECRET_MASK.into(),
            namespace: None,
            mount: "secret".into(),
        });
        assert!(merge_vault_config(incoming_changed_url, &existing).is_err());
    }

    #[test]
    fn assignment_matching() {
        let assignments = vec![VaultProviderAssignment {
            project_id: "proj-1".into(),
            environment_ids: vec!["env-1".into()],
        }];
        assert!(is_vault_provider_assigned(
            &assignments,
            "proj-1",
            Some("env-1")
        ));
        assert!(!is_vault_provider_assigned(
            &assignments,
            "proj-1",
            Some("env-2")
        ));
        assert!(!is_vault_provider_assigned(&assignments, "proj-1", None));
        assert!(!is_vault_provider_assigned(
            &assignments,
            "proj-2",
            Some("env-1")
        ));

        let project_wide = vec![VaultProviderAssignment {
            project_id: "proj-1".into(),
            environment_ids: vec![],
        }];
        assert!(is_vault_provider_assigned(&project_wide, "proj-1", None));
        assert!(is_vault_provider_assigned(
            &project_wide,
            "proj-1",
            Some("env-99")
        ));
    }

    #[test]
    fn strip_phase_token_prefixes() {
        assert_eq!(normalize_phase_token("Bearer ServiceAccount abc"), "abc");
        assert_eq!(normalize_phase_token("ServiceAccount xyz"), "xyz");
        assert_eq!(normalize_phase_token("rawtok"), "rawtok");
    }
}
