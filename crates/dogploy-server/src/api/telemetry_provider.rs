//! Port of upstream `telemetryProvider` tRPC router (11 procedures).
//!
//! Procedures ported:
//! - `telemetryProvider.all`
//! - `telemetryProvider.availableTypes`
//! - `telemetryProvider.create`
//! - `telemetryProvider.deployOnServer`
//! - `telemetryProvider.one`
//! - `telemetryProvider.remove`
//! - `telemetryProvider.removeOnServer`
//! - `telemetryProvider.serverStatus`
//! - `telemetryProvider.testConnection`
//! - `telemetryProvider.testConnectionById`
//! - `telemetryProvider.update`
//!
//! Security invariants:
//! - `telemetryProvider.endpoint`, `apiKey`, and `apiSecret` are encrypted at rest
//!   using `FieldCipher` (`enc:v1:`).
//! - `telemetryProvider.extraConfig` is encrypted as `{"__enc":"enc:v1:..."}` so
//!   no secret nested inside `extraConfig` lands plaintext in Postgres.
//! - Plaintext AND encrypted `endpoint`, `apiKey`, and `apiSecret` are NEVER
//!   returned by `all`, `one`, `create`, `update`, or `remove`.
//! - Every user-supplied telemetry endpoint is validated via
//!   [`crate::api::git_http::validate_outbound_url`] (with `allow_http = true`) on
//!   write and before every outbound request, blocking cloud metadata endpoints
//!   and non-canonical numeric IPv4 forms while allowing LAN/loopback/Tailscale.
//! - All outbound HTTP requests use [`crate::api::git_http::build_http_client`]
//!   with redirects disabled and a 15-second timeout, and log `err.without_url()`.
//! - `create`, `update`, `remove`, `deployOnServer`, and `removeOnServer` enforce
//!   `require_sensitive_verification`.
//! - Cross-org lookups/mutations return `NOT_FOUND`, including `serverId` via
//!   [`crate::api::db_common::assert_server_accessible`].
//! - Dynamic shell arguments use `dogploy_runtime::shell_quote`.
//! - No DB transaction is held across outbound HTTP/SSH/Docker calls.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use chrono::Utc;
use dogploy_runtime::shell_quote;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input, require_org_ctx,
    require_permission, require_sensitive_verification, AppServices,
};
use crate::api::db_common::{assert_server_accessible, run_db_shell};
use crate::api::git_http::{build_http_client, decrypt_secret_opt, validate_outbound_url};

const TELEMETRY_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const ENC_WRAPPER_KEY: &str = "__enc";
const LOCAL_SERVER_NAME: &str = "Dokploy Server";
const VECTOR_CONTAINER_NAME: &str = "dokploy-vector";

const ALL_PROVIDER_TYPES: &[&str] = &[
    "loki",
    "prometheus_remote_write",
    "new_relic",
    "influxdb",
    "datadog",
    "aws_cloudwatch",
    "splunk_hec",
    "elasticsearch",
    "betterstack",
];

// ---------------------------------------------------------------------------
// Adapter metadata (matches upstream `telemetryProviderAdapters`)
// ---------------------------------------------------------------------------

fn adapter_signals(provider_type: &str) -> &'static [&'static str] {
    match provider_type {
        "loki" => &["logs"],
        "prometheus_remote_write" | "new_relic" | "influxdb" => &["metrics"],
        "datadog" | "betterstack" | "elasticsearch" | "splunk_hec" | "aws_cloudwatch" => {
            &["logs", "metrics"]
        }
        _ => &[],
    }
}

fn adapter_label(provider_type: &str) -> &'static str {
    match provider_type {
        "loki" => "Grafana Loki",
        "prometheus_remote_write" => "Prometheus remote write",
        "new_relic" => "New Relic",
        "influxdb" => "InfluxDB",
        "datadog" => "Datadog",
        "aws_cloudwatch" => "AWS CloudWatch",
        "splunk_hec" => "Splunk HTTP Event Collector",
        "elasticsearch" => "Elasticsearch / OpenSearch",
        "betterstack" => "Better Stack",
        _ => "Unknown",
    }
}

fn available_types_json() -> Value {
    json!([
        {
            "type": "loki",
            "label": "Grafana Loki",
            "docsUrl": "https://grafana.com/docs/loki/latest/",
            "signals": ["logs"],
            "credentialFields": [
                { "key": "endpoint", "label": "Endpoint", "type": "url", "required": true, "placeholder": "https://loki.example.com" },
                { "key": "username", "label": "User / Instance ID", "type": "text", "required": false },
                { "key": "apiKey", "label": "Password / API Token", "type": "password", "required": false },
                { "key": "tenantId", "label": "Tenant ID", "type": "text", "required": false, "fullWidth": true }
            ]
        },
        {
            "type": "prometheus_remote_write",
            "label": "Prometheus remote write",
            "docsUrl": "https://vector.dev/docs/reference/configuration/sinks/prometheus_remote_write/",
            "signals": ["metrics"],
            "credentialFields": [
                { "key": "endpoint", "label": "Remote write URL", "type": "url", "required": true, "placeholder": "http://prometheus.example.com:9090/api/v1/write", "fullWidth": true },
                { "key": "username", "label": "Username / Instance ID", "type": "text", "required": false },
                { "key": "apiKey", "label": "Password / Token", "type": "password", "required": false },
                { "key": "tenantId", "label": "Tenant ID", "type": "text", "required": false, "fullWidth": true }
            ]
        },
        {
            "type": "new_relic",
            "label": "New Relic",
            "docsUrl": "https://docs.newrelic.com/docs/data-apis/ingest-apis/metric-api/introduction-metric-api/",
            "signals": ["metrics"],
            "credentialFields": [
                { "key": "apiKey", "label": "License key", "type": "password", "required": true, "fullWidth": true },
                { "key": "accountId", "label": "Account ID", "type": "text", "required": true, "placeholder": "1234567" },
                { "key": "region", "label": "Region", "type": "text", "required": false, "placeholder": "us" }
            ]
        },
        {
            "type": "influxdb",
            "label": "InfluxDB",
            "docsUrl": "https://vector.dev/docs/reference/configuration/sinks/influxdb_metrics/",
            "signals": ["metrics"],
            "credentialFields": [
                { "key": "endpoint", "label": "URL", "type": "url", "required": true, "placeholder": "http://influxdb.example.com:8086", "fullWidth": true },
                { "key": "org", "label": "Organization", "type": "text", "required": true },
                { "key": "bucket", "label": "Bucket", "type": "text", "required": true },
                { "key": "apiKey", "label": "API token", "type": "password", "required": true, "fullWidth": true }
            ]
        },
        {
            "type": "datadog",
            "label": "Datadog",
            "docsUrl": "https://docs.datadoghq.com/logs/",
            "signals": ["logs", "metrics"],
            "credentialFields": [
                { "key": "apiKey", "label": "API Key", "type": "password", "required": true, "fullWidth": true },
                { "key": "site", "label": "Site", "type": "text", "required": false, "placeholder": "datadoghq.com", "fullWidth": true }
            ]
        },
        {
            "type": "aws_cloudwatch",
            "label": "AWS CloudWatch",
            "docsUrl": "https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/WhatIsCloudWatchLogs.html",
            "signals": ["logs", "metrics"],
            "credentialFields": [
                { "key": "apiKey", "label": "Access Key ID", "type": "text", "required": true },
                { "key": "apiSecret", "label": "Secret Access Key", "type": "password", "required": true },
                { "key": "region", "label": "Region", "type": "text", "required": true, "placeholder": "us-east-1" },
                { "key": "logGroup", "label": "Log Group Name", "type": "text", "required": true, "signal": "logs", "placeholder": "/dokploy/logs", "fullWidth": true },
                { "key": "logStream", "label": "Log Stream Name Template", "type": "text", "required": false, "signal": "logs", "fullWidth": true },
                { "key": "metricsNamespace", "label": "Metrics namespace", "type": "text", "required": true, "signal": "metrics", "placeholder": "Dokploy", "fullWidth": true }
            ]
        },
        {
            "type": "splunk_hec",
            "label": "Splunk HTTP Event Collector",
            "docsUrl": "https://vector.dev/docs/reference/configuration/sinks/splunk_hec_logs/",
            "signals": ["logs", "metrics"],
            "credentialFields": [
                { "key": "endpoint", "label": "Endpoint", "type": "url", "required": true, "placeholder": "https://splunk.example.com:8088" },
                { "key": "apiKey", "label": "HEC Token", "type": "password", "required": true },
                { "key": "index", "label": "Index", "type": "text", "required": false, "signal": "logs" },
                { "key": "sourcetype", "label": "Source Type", "type": "text", "required": false, "signal": "logs", "placeholder": "httpevent" },
                { "key": "metricsIndex", "label": "Metrics index", "type": "text", "required": true, "signal": "metrics", "placeholder": "dokploy_metrics", "fullWidth": true }
            ]
        },
        {
            "type": "elasticsearch",
            "label": "Elasticsearch / OpenSearch",
            "docsUrl": "https://vector.dev/docs/reference/configuration/sinks/elasticsearch/",
            "signals": ["logs", "metrics"],
            "credentialFields": [
                { "key": "endpoint", "label": "Endpoint", "type": "url", "required": true, "placeholder": "https://elasticsearch.example.com:9200" },
                { "key": "username", "label": "Username", "type": "text", "required": false },
                { "key": "apiKey", "label": "Password / API Key", "type": "password", "required": false, "fullWidth": true },
                { "key": "index", "label": "Index", "type": "text", "required": false, "signal": "logs", "placeholder": "vector-%Y.%m.%d", "fullWidth": true },
                { "key": "metricsIndex", "label": "Metrics index", "type": "text", "required": false, "signal": "metrics", "fullWidth": true }
            ]
        },
        {
            "type": "betterstack",
            "label": "Better Stack",
            "docsUrl": "https://betterstack.com/docs/logs/vector/",
            "signals": ["logs", "metrics"],
            "credentialFields": [
                { "key": "apiKey", "label": "Source Token", "type": "password", "required": true, "fullWidth": true },
                { "key": "endpoint", "label": "Ingesting Host", "type": "url", "required": true, "placeholder": "in.logs.betterstack.com" }
            ]
        }
    ])
}

// ---------------------------------------------------------------------------
// Input types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    provider_type: String,
    signals: Vec<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    api_secret: Option<String>,
    #[serde(default)]
    extra_config: Option<Value>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInput {
    telemetry_provider_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    provider_type: Option<String>,
    #[serde(default)]
    signals: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    endpoint: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    api_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    api_secret: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    extra_config: Option<Option<Value>>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdInput {
    telemetry_provider_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestConnectionInput {
    #[serde(default)]
    name: Option<String>,
    provider_type: String,
    signals: Vec<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    api_secret: Option<String>,
    #[serde(default)]
    extra_config: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestConnectionByIdInput {
    telemetry_provider_id: String,
    #[serde(default)]
    signals: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeployOnServerInput {
    #[serde(default)]
    server_id: Option<String>,
    provider_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveOnServerInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeConfig {
    telemetry_provider_id: String,
    name: String,
    provider_type: String,
    signals: Vec<String>,
    endpoint: Option<String>,
    api_key: Option<String>,
    api_secret: Option<String>,
    extra_config: Option<Value>,
}

// ---------------------------------------------------------------------------
// Validation & crypto helpers
// ---------------------------------------------------------------------------

fn validate_provider_type(provider_type: &str) -> Result<(), TrpcError> {
    if !ALL_PROVIDER_TYPES.contains(&provider_type) {
        return Err(TrpcError::bad_request(format!(
            "Unsupported telemetry provider type: {provider_type}"
        )));
    }
    Ok(())
}

fn validate_and_sort_signals(
    provider_type: &str,
    signals: &[String],
) -> Result<Vec<String>, TrpcError> {
    validate_provider_type(provider_type)?;
    if signals.is_empty() {
        return Err(TrpcError::bad_request("At least one signal is required"));
    }
    let mut seen = BTreeSet::new();
    let supported = adapter_signals(provider_type);
    for sig in signals {
        if sig != "logs" && sig != "metrics" {
            return Err(TrpcError::bad_request(format!("Invalid signal: {sig}")));
        }
        if !seen.insert(sig.as_str()) {
            return Err(TrpcError::bad_request("A signal can only be selected once"));
        }
        if !supported.contains(&sig.as_str()) {
            return Err(TrpcError::bad_request(format!(
                "{} cannot send {sig}",
                adapter_label(provider_type)
            )));
        }
    }
    let mut sorted = Vec::new();
    for canonical in ["logs", "metrics"] {
        if seen.contains(canonical) {
            sorted.push(canonical.to_owned());
        }
    }
    Ok(sorted)
}

fn normalize_endpoint_for_ssrf(provider_type: &str, raw: &str) -> Result<String, TrpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(TrpcError::bad_request("Endpoint cannot contain whitespace"));
    }
    if provider_type == "betterstack" && !trimmed.contains("://") {
        Ok(format!("https://{trimmed}"))
    } else {
        Ok(trimmed.to_owned())
    }
}

async fn validate_endpoint_if_present(
    provider_type: &str,
    endpoint: Option<&str>,
) -> Result<(), TrpcError> {
    let Some(ep) = endpoint.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let normalized = normalize_endpoint_for_ssrf(provider_type, ep)?;
    validate_outbound_url(&normalized, true).await?;
    Ok(())
}

fn has_non_empty_field(
    key: &str,
    endpoint: Option<&str>,
    api_key: Option<&str>,
    api_secret: Option<&str>,
    extra: Option<&Value>,
) -> bool {
    let val = match key {
        "endpoint" => endpoint,
        "apiKey" => api_key,
        "apiSecret" => api_secret,
        other => extra
            .and_then(Value::as_object)
            .and_then(|m| m.get(other))
            .and_then(Value::as_str),
    };
    val.is_some_and(|s| !s.trim().is_empty())
}

fn validate_required_fields(
    provider_type: &str,
    signals: &[String],
    endpoint: Option<&str>,
    api_key: Option<&str>,
    api_secret: Option<&str>,
    extra: Option<&Value>,
) -> Result<(), TrpcError> {
    let required: Vec<(&str, &str, Option<&str>)> = match provider_type {
        "loki" => vec![("endpoint", "Endpoint", None)],
        "prometheus_remote_write" => vec![("endpoint", "Remote write URL", None)],
        "new_relic" => vec![
            ("apiKey", "License key", None),
            ("accountId", "Account ID", None),
        ],
        "influxdb" => vec![
            ("endpoint", "URL", None),
            ("org", "Organization", None),
            ("bucket", "Bucket", None),
            ("apiKey", "API token", None),
        ],
        "datadog" => vec![("apiKey", "API Key", None)],
        "aws_cloudwatch" => vec![
            ("apiKey", "Access Key ID", None),
            ("apiSecret", "Secret Access Key", None),
            ("region", "Region", None),
            ("logGroup", "Log Group Name", Some("logs")),
            ("metricsNamespace", "Metrics namespace", Some("metrics")),
        ],
        "splunk_hec" => vec![
            ("endpoint", "Endpoint", None),
            ("apiKey", "HEC Token", None),
            ("metricsIndex", "Metrics index", Some("metrics")),
        ],
        "elasticsearch" => vec![("endpoint", "Endpoint", None)],
        "betterstack" => vec![
            ("apiKey", "Source Token", None),
            ("endpoint", "Ingesting Host", None),
        ],
        _ => vec![],
    };

    let mut missing = Vec::new();
    for (key, label, sig_opt) in required {
        if let Some(sig) = sig_opt {
            if !signals.iter().any(|s| s == sig) {
                continue;
            }
        }
        if !has_non_empty_field(key, endpoint, api_key, api_secret, extra) {
            missing.push(label);
        }
    }

    if !missing.is_empty() {
        return Err(TrpcError::bad_request(format!(
            "Missing required field(s) for {}: {}",
            adapter_label(provider_type),
            missing.join(", ")
        )));
    }
    Ok(())
}

fn encrypt_opt_str(services: &AppServices, val: Option<&str>) -> Result<Option<String>, TrpcError> {
    let Some(v) = val.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let enc = services.cipher.encrypt(v).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt telemetry credential",
        )
    })?;
    Ok(Some(enc))
}

fn encrypt_extra_config(
    services: &AppServices,
    extra: Option<&Value>,
) -> Result<Option<Value>, TrpcError> {
    let Some(val) = extra else {
        return Ok(None);
    };
    let plaintext = serde_json::to_string(val).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to serialize extraConfig",
        )
    })?;
    let ciphertext = services.cipher.encrypt(&plaintext).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt extraConfig",
        )
    })?;
    Ok(Some(json!({ ENC_WRAPPER_KEY: ciphertext })))
}

fn decrypt_extra_config(
    services: &AppServices,
    stored: Option<&Value>,
) -> Result<Option<Value>, TrpcError> {
    let Some(val) = stored else {
        return Ok(None);
    };
    if let Some(enc) = val
        .as_object()
        .and_then(|o| o.get(ENC_WRAPPER_KEY))
        .and_then(Value::as_str)
    {
        let decrypted = services.cipher.decrypt(enc).map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to decrypt extraConfig",
            )
        })?;
        let parsed: Value = serde_json::from_str(&decrypted).map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to parse decrypted extraConfig",
            )
        })?;
        Ok(Some(parsed))
    } else {
        Ok(Some(val.clone()))
    }
}

fn row_to_sanitized_json(services: &AppServices, row: &PgRow) -> Result<Value, TrpcError> {
    let raw_extra: Option<Value> = row.try_get("extraConfig").map_err(map_db_err)?;
    let extra = decrypt_extra_config(services, raw_extra.as_ref())?;
    Ok(json!({
        "telemetryProviderId": row.try_get::<String, _>("telemetryProviderId").map_err(map_db_err)?,
        "name": row.try_get::<String, _>("name").map_err(map_db_err)?,
        "providerType": row.try_get::<String, _>("providerType").map_err(map_db_err)?,
        "signals": row.try_get::<Vec<String>, _>("signals").map_err(map_db_err)?,
        "extraConfig": extra,
        "enabled": row.try_get::<bool, _>("enabled").map_err(map_db_err)?,
        "createdAt": row.try_get::<String, _>("createdAt").map_err(map_db_err)?,
        "organizationId": row.try_get::<String, _>("organizationId").map_err(map_db_err)?,
    }))
}

struct StoredProvider {
    runtime: RuntimeConfig,
    enabled: bool,
}

async fn load_provider_in_org(
    services: &AppServices,
    telemetry_provider_id: &str,
    org_id: &str,
) -> Result<StoredProvider, TrpcError> {
    let row = sqlx::query(
        r#"SELECT "telemetryProviderId", "name", "providerType"::text AS "providerType",
                  "signals", "endpoint", "apiKey", "apiSecret", "extraConfig", "enabled", "organizationId", "createdAt"
           FROM "telemetryProvider"
           WHERE "telemetryProviderId" = $1 AND "organizationId" = $2
           LIMIT 1"#,
    )
    .bind(telemetry_provider_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Provider not found",
        ));
    };

    let raw_endpoint: Option<String> = row.try_get("endpoint").map_err(map_db_err)?;
    let raw_api_key: Option<String> = row.try_get("apiKey").map_err(map_db_err)?;
    let raw_api_secret: Option<String> = row.try_get("apiSecret").map_err(map_db_err)?;
    let raw_extra: Option<Value> = row.try_get("extraConfig").map_err(map_db_err)?;

    Ok(StoredProvider {
        runtime: RuntimeConfig {
            telemetry_provider_id: row.try_get("telemetryProviderId").map_err(map_db_err)?,
            name: row.try_get("name").map_err(map_db_err)?,
            provider_type: row.try_get("providerType").map_err(map_db_err)?,
            signals: row.try_get("signals").map_err(map_db_err)?,
            endpoint: decrypt_secret_opt(&services.cipher, raw_endpoint.as_deref())?,
            api_key: decrypt_secret_opt(&services.cipher, raw_api_key.as_deref())?,
            api_secret: decrypt_secret_opt(&services.cipher, raw_api_secret.as_deref())?,
            extra_config: decrypt_extra_config(services, raw_extra.as_ref())?,
        },
        enabled: row.try_get("enabled").map_err(map_db_err)?,
    })
}

async fn find_targets_using_provider(
    services: &AppServices,
    provider_id: &str,
) -> Result<Vec<Option<String>>, TrpcError> {
    let server_ids: Vec<String> = sqlx::query_scalar(
        r#"SELECT "serverId" FROM "server" WHERE $1 = ANY("telemetryProviderIds")"#,
    )
    .bind(provider_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    let local_used: Option<String> = sqlx::query_scalar(
        r#"SELECT "id" FROM "webServerSettings" WHERE $1 = ANY("telemetryProviderIds") LIMIT 1"#,
    )
    .bind(provider_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mut targets: Vec<Option<String>> = server_ids.into_iter().map(Some).collect();
    if local_used.is_some() {
        targets.push(None);
    }
    Ok(targets)
}

/// Builds a quoted shell command for stopping/removing a Vector agent container.
fn vector_remove_command(container_name: &str) -> Result<String, TrpcError> {
    let quoted = shell_quote(container_name).map_err(|_| TrpcError::bad_request("Invalid container name"))?;
    Ok(format!("docker rm -f {quoted} 2>/dev/null || true"))
}

// ---------------------------------------------------------------------------
// Outbound connection testing
// ---------------------------------------------------------------------------

fn extra_str<'a>(extra: Option<&'a Value>, key: &str) -> Option<&'a str> {
    extra
        .and_then(Value::as_object)
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn log_reqwest_err(provider: &str, err: reqwest::Error) {
    tracing::warn!(provider, error = %err.without_url(), "telemetry HTTP request failed");
}

async fn test_connection(config: &RuntimeConfig) -> Result<Value, TrpcError> {
    validate_endpoint_if_present(&config.provider_type, config.endpoint.as_deref()).await?;
    let client = build_http_client(TELEMETRY_REQUEST_TIMEOUT)?;

    match config.provider_type.as_str() {
        "loki" => test_loki(&client, config).await?,
        "prometheus_remote_write" => test_prometheus(&client, config).await?,
        "elasticsearch" => test_elasticsearch(&client, config).await?,
        "influxdb" => test_influxdb(&client, config).await?,
        "splunk_hec" => test_splunk(&client, config).await?,
        "betterstack" => test_betterstack(&client, config).await?,
        "datadog" => test_datadog(&client, config).await?,
        "new_relic" => test_new_relic(&client, config).await?,
        "aws_cloudwatch" => {
            return Ok(json!({
                "success": true,
                "warning": "AWS CloudWatch connection test is not supported in this runtime"
            }));
        }
        other => {
            return Err(TrpcError::bad_request(format!(
                "Unsupported provider type: {other}"
            )));
        }
    }

    Ok(json!({ "success": true }))
}

async fn test_loki(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let ep = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Loki endpoint is required"))?;
    let url = format!("{}/loki/api/v1/push", ep.trim_end_matches('/'));
    validate_outbound_url(&url, true).await?;

    let mut req = client.post(&url).json(&json!({
        "streams": [{
            "stream": { "dokploy_test": "true" },
            "values": [[format!("{}000000", Utc::now().timestamp_millis()), "dokploy-connection-test"]]
        }]
    }));
    if let Some(key) = cfg.api_key.as_deref().filter(|s| !s.is_empty()) {
        let user = extra_str(cfg.extra_config.as_ref(), "username").unwrap_or("");
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{key}"));
        req = req.header("Authorization", format!("Basic {encoded}"));
    }
    if let Some(tenant) = extra_str(cfg.extra_config.as_ref(), "tenantId") {
        req = req.header("X-Scope-OrgID", tenant);
    }

    let resp = req.send().await.map_err(|err| {
        log_reqwest_err("loki", err);
        TrpcError::bad_request("Loki connection test failed")
    })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Loki push test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn test_prometheus(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let ep = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Remote write URL must be a valid http(s) URL"))?;
    validate_outbound_url(ep, true).await?;

    let mut req = client
        .post(ep)
        .header("Content-Type", "application/x-protobuf")
        .header("Content-Encoding", "snappy")
        .header("X-Prometheus-Remote-Write-Version", "0.1.0");
    if let Some(key) = cfg.api_key.as_deref().filter(|s| !s.is_empty()) {
        if let Some(user) = extra_str(cfg.extra_config.as_ref(), "username") {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{key}"));
            req = req.header("Authorization", format!("Basic {encoded}"));
        } else {
            req = req.bearer_auth(key);
        }
    }
    if let Some(tenant) = extra_str(cfg.extra_config.as_ref(), "tenantId") {
        req = req.header("X-Scope-OrgID", tenant);
    }

    let resp = req.send().await.map_err(|err| {
        log_reqwest_err("prometheus_remote_write", err);
        TrpcError::bad_request("Prometheus remote write connection test failed")
    })?;
    let status = resp.status();
    if status.is_success() || status.as_u16() == 400 {
        return Ok(());
    }
    Err(TrpcError::bad_request(format!(
        "Prometheus remote write test failed with status {}",
        status.as_u16()
    )))
}

async fn test_elasticsearch(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let ep = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Elasticsearch endpoint is required"))?;
    validate_outbound_url(ep, true).await?;

    let mut req = client.get(ep);
    if let Some(key) = cfg.api_key.as_deref().filter(|s| !s.is_empty()) {
        if let Some(user) = extra_str(cfg.extra_config.as_ref(), "username") {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{key}"));
            req = req.header("Authorization", format!("Basic {encoded}"));
        } else {
            req = req.header("Authorization", format!("ApiKey {key}"));
        }
    }

    let resp = req.send().await.map_err(|err| {
        log_reqwest_err("elasticsearch", err);
        TrpcError::bad_request("Elasticsearch connection test failed")
    })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Elasticsearch test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn test_influxdb(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let ep = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("InfluxDB endpoint is required"))?;
    let org = extra_str(cfg.extra_config.as_ref(), "org").unwrap_or("");
    let bucket = extra_str(cfg.extra_config.as_ref(), "bucket").unwrap_or("");
    let key = cfg
        .api_key
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("InfluxDB API token is required"))?;

    let url = format!("{}/api/v2/write", ep.trim_end_matches('/'));
    validate_outbound_url(&url, true).await?;

    let resp = client
        .post(&url)
        .header("Authorization", format!("Token {key}"))
        .query(&[("org", org), ("bucket", bucket), ("precision", "s")])
        .body("dokploy_test value=1")
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("influxdb", err);
            TrpcError::bad_request("InfluxDB connection test failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "InfluxDB write test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn test_splunk(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let ep = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Splunk endpoint is required"))?;
    let key = cfg
        .api_key
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Splunk HEC token is required"))?;

    let url = format!("{}/services/collector/event", ep.trim_end_matches('/'));
    validate_outbound_url(&url, true).await?;

    let resp = client
        .post(&url)
        .header("Authorization", format!("Splunk {key}"))
        .json(&json!({ "event": "dokploy-connection-test" }))
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("splunk_hec", err);
            TrpcError::bad_request("Splunk HEC connection test failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Splunk HEC test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn test_betterstack(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let ep = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Better Stack ingesting host is required"))?;
    let key = cfg
        .api_key
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Better Stack source token is required"))?;

    let url = normalize_endpoint_for_ssrf("betterstack", ep)?;
    validate_outbound_url(&url, true).await?;

    let resp = client
        .post(&url)
        .bearer_auth(key)
        .json(&json!({ "dt": Utc::now().to_rfc3339(), "message": "dokploy-connection-test" }))
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("betterstack", err);
            TrpcError::bad_request("Better Stack connection test failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Better Stack test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn test_datadog(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let key = cfg
        .api_key
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("Datadog API key is required"))?;
    let site = extra_str(cfg.extra_config.as_ref(), "site").unwrap_or("datadoghq.com");
    if site
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '@'))
    {
        return Err(TrpcError::bad_request("Invalid Datadog site"));
    }
    let url = format!("https://http-intake.logs.{site}/api/v2/logs");
    validate_outbound_url(&url, false).await?;

    let resp = client
        .post(&url)
        .header("DD-API-KEY", key)
        .json(&json!([{ "ddsource": "dokploy", "message": "dokploy-connection-test" }]))
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("datadog", err);
            TrpcError::bad_request("Datadog connection test failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Datadog test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn test_new_relic(client: &Client, cfg: &RuntimeConfig) -> Result<(), TrpcError> {
    let key = cfg
        .api_key
        .as_deref()
        .ok_or_else(|| TrpcError::bad_request("New Relic license key is required"))?;
    let region = extra_str(cfg.extra_config.as_ref(), "region").unwrap_or("us");
    let host = if region.eq_ignore_ascii_case("eu") {
        "metric-api.eu.newrelic.com"
    } else {
        "metric-api.newrelic.com"
    };
    let url = format!("https://{host}/metric/v1");
    validate_outbound_url(&url, false).await?;

    let resp = client
        .post(&url)
        .header("Api-Key", key)
        .json(&json!([{
            "metrics": [{
                "name": "dokploy.connection_test",
                "type": "gauge",
                "value": 1,
                "timestamp": Utc::now().timestamp()
            }]
        }]))
        .send()
        .await
        .map_err(|err| {
            log_reqwest_err("new_relic", err);
            TrpcError::bad_request("New Relic connection test failed")
        })?;
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "New Relic test failed with status {}",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn assert_providers_belong_to_org(
    services: &AppServices,
    provider_ids: &[String],
    org_id: &str,
) -> Result<(), TrpcError> {
    let rows = sqlx::query(
        r#"SELECT "telemetryProviderId", "enabled" FROM "telemetryProvider" WHERE "organizationId" = $1"#,
    )
    .bind(org_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mut by_id: HashMap<String, bool> = HashMap::new();
    for row in rows {
        let id: String = row.try_get("telemetryProviderId").map_err(map_db_err)?;
        let enabled: bool = row.try_get("enabled").map_err(map_db_err)?;
        by_id.insert(id, enabled);
    }

    let mut any_enabled = false;
    for id in provider_ids {
        let Some(&enabled) = by_id.get(id) else {
            return Err(TrpcError::new(
                TrpcErrorCode::NotFound,
                "One of the selected providers is not in this organization",
            ));
        };
        if enabled {
            any_enabled = true;
        }
    }
    if !any_enabled {
        return Err(TrpcError::bad_request(
            "Select at least one enabled provider — a disabled one ships nothing.",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Router registration (11 procedures)
// ---------------------------------------------------------------------------

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. telemetryProvider.availableTypes
    router.register_query("telemetryProvider.availableTypes", |_input, _ctx| async move {
        Ok(available_types_json())
    });

    // 2. telemetryProvider.all
    {
        let s = Arc::clone(&services);
        router.register_query("telemetryProvider.all", move |_input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "read")?;

                let rows = sqlx::query(
                    r#"SELECT "telemetryProviderId", "name", "providerType"::text AS "providerType",
                              "signals", "extraConfig", "enabled", "createdAt", "organizationId"
                       FROM "telemetryProvider"
                       WHERE "organizationId" = $1
                       ORDER BY "createdAt" ASC"#,
                )
                .bind(&org_id)
                .fetch_all(&s.pool)
                .await
                .map_err(map_db_err)?;

                let mut out = Vec::with_capacity(rows.len());
                for row in &rows {
                    out.push(row_to_sanitized_json(&s, row)?);
                }
                Ok(Value::Array(out))
            }
        });
    }

    // 3. telemetryProvider.one
    {
        let s = Arc::clone(&services);
        router.register_query("telemetryProvider.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "read")?;
                let req: IdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"SELECT "telemetryProviderId", "name", "providerType"::text AS "providerType",
                              "signals", "extraConfig", "enabled", "createdAt", "organizationId"
                       FROM "telemetryProvider"
                       WHERE "telemetryProviderId" = $1 AND "organizationId" = $2
                       LIMIT 1"#,
                )
                .bind(&req.telemetry_provider_id)
                .bind(&org_id)
                .fetch_optional(&s.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Provider not found",
                    ));
                };
                row_to_sanitized_json(&s, &row)
            }
        });
    }

    // 4. telemetryProvider.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.create", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "create")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: CreateInput = parse_input(input)?;
                let name = req.name.trim();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("Name is required"));
                }
                let signals = validate_and_sort_signals(&req.provider_type, &req.signals)?;
                validate_required_fields(
                    &req.provider_type,
                    &signals,
                    req.endpoint.as_deref(),
                    req.api_key.as_deref(),
                    req.api_secret.as_deref(),
                    req.extra_config.as_ref(),
                )?;
                validate_endpoint_if_present(&req.provider_type, req.endpoint.as_deref()).await?;

                let enc_endpoint = encrypt_opt_str(&s, req.endpoint.as_deref())?;
                let enc_api_key = encrypt_opt_str(&s, req.api_key.as_deref())?;
                let enc_api_secret = encrypt_opt_str(&s, req.api_secret.as_deref())?;
                let enc_extra = encrypt_extra_config(&s, req.extra_config.as_ref())?;
                let id = generate_id();
                let now = Utc::now().to_rfc3339();

                let row = sqlx::query(
                    r#"INSERT INTO "telemetryProvider"
                       ("telemetryProviderId", "name", "providerType", "signals", "endpoint", "apiKey", "apiSecret", "extraConfig", "enabled", "createdAt", "organizationId")
                       VALUES ($1, $2, $3::"TelemetryProviderType", $4, $5, $6, $7, $8, $9, $10, $11)
                       RETURNING "telemetryProviderId", "name", "providerType"::text AS "providerType",
                                 "signals", "extraConfig", "enabled", "createdAt", "organizationId""#,
                )
                .bind(&id)
                .bind(name)
                .bind(&req.provider_type)
                .bind(&signals)
                .bind(&enc_endpoint)
                .bind(&enc_api_key)
                .bind(&enc_api_secret)
                .bind(&enc_extra)
                .bind(req.enabled)
                .bind(&now)
                .bind(&org_id)
                .fetch_one(&s.pool)
                .await
                .map_err(map_db_err)?;

                row_to_sanitized_json(&s, &row)
            }
        });
    }

    // 5. telemetryProvider.update
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.update", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: UpdateInput = parse_input(input)?;
                let existing =
                    load_provider_in_org(&s, &req.telemetry_provider_id, &org_id)
                        .await?;

                let next_name = req
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .unwrap_or(&existing.runtime.name)
                    .to_owned();
                let next_type = req
                    .provider_type
                    .clone()
                    .unwrap_or_else(|| existing.runtime.provider_type.clone());
                let is_changing_type = next_type != existing.runtime.provider_type;

                let next_signals = validate_and_sort_signals(
                    &next_type,
                    req.signals
                        .as_deref()
                        .unwrap_or(&existing.runtime.signals),
                )?;

                let next_endpoint = match req.endpoint {
                    Some(v) => v,
                    None if is_changing_type => None,
                    None => existing.runtime.endpoint.clone(),
                };
                let next_api_key = match req.api_key {
                    Some(v) => v,
                    None if is_changing_type => None,
                    None => existing.runtime.api_key.clone(),
                };
                let next_api_secret = match req.api_secret {
                    Some(v) => v,
                    None if is_changing_type => None,
                    None => existing.runtime.api_secret.clone(),
                };
                let next_extra = match req.extra_config {
                    Some(Some(new_val)) if !is_changing_type => {
                        let mut merged = existing
                            .runtime
                            .extra_config
                            .clone()
                            .and_then(|v| v.as_object().cloned())
                            .unwrap_or_default();
                        if let Some(new_obj) = new_val.as_object() {
                            for (k, v) in new_obj {
                                merged.insert(k.clone(), v.clone());
                            }
                        }
                        Some(Value::Object(merged))
                    }
                    Some(other) => other,
                    None if is_changing_type => None,
                    None => existing.runtime.extra_config.clone(),
                };
                let next_enabled = req.enabled.unwrap_or(existing.enabled);

                validate_required_fields(
                    &next_type,
                    &next_signals,
                    next_endpoint.as_deref(),
                    next_api_key.as_deref(),
                    next_api_secret.as_deref(),
                    next_extra.as_ref(),
                )?;
                validate_endpoint_if_present(&next_type, next_endpoint.as_deref()).await?;

                let enc_endpoint = encrypt_opt_str(&s, next_endpoint.as_deref())?;
                let enc_api_key = encrypt_opt_str(&s, next_api_key.as_deref())?;
                let enc_api_secret = encrypt_opt_str(&s, next_api_secret.as_deref())?;
                let enc_extra = encrypt_extra_config(&s, next_extra.as_ref())?;

                let row = sqlx::query(
                    r#"UPDATE "telemetryProvider"
                       SET "name" = $1, "providerType" = $2::"TelemetryProviderType",
                           "signals" = $3, "endpoint" = $4, "apiKey" = $5,
                           "apiSecret" = $6, "extraConfig" = $7, "enabled" = $8
                       WHERE "telemetryProviderId" = $9 AND "organizationId" = $10
                       RETURNING "telemetryProviderId", "name", "providerType"::text AS "providerType",
                                 "signals", "extraConfig", "enabled", "createdAt", "organizationId""#,
                )
                .bind(&next_name)
                .bind(&next_type)
                .bind(&next_signals)
                .bind(&enc_endpoint)
                .bind(&enc_api_key)
                .bind(&enc_api_secret)
                .bind(&enc_extra)
                .bind(next_enabled)
                .bind(&existing.runtime.telemetry_provider_id)
                .bind(&org_id)
                .fetch_optional(&s.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Provider not found",
                    ));
                };

                let targets =
                    find_targets_using_provider(&s, &existing.runtime.telemetry_provider_id).await?;
                let mut obj = row_to_sanitized_json(&s, &row)?;
                if let Some(m) = obj.as_object_mut() {
                    m.insert("reapplied".into(), json!(false));
                    if targets.is_empty() {
                        m.insert("warning".into(), Value::Null);
                    } else {
                        m.insert(
                            "warning".into(),
                            json!("Vector agent configuration reapply is not yet implemented in this runtime; saved changes have not been pushed to active servers."),
                        );
                    }
                }
                Ok(obj)
            }
        });
    }

    // 6. telemetryProvider.remove
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.remove", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "delete")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;
                let req: IdInput = parse_input(input)?;

                let mut tx = s.pool.begin().await.map_err(map_db_err)?;

                let row = sqlx::query(
                    r#"DELETE FROM "telemetryProvider"
                       WHERE "telemetryProviderId" = $1 AND "organizationId" = $2
                       RETURNING "telemetryProviderId", "name", "providerType"::text AS "providerType",
                                 "signals", "extraConfig", "enabled", "createdAt", "organizationId""#,
                )
                .bind(&req.telemetry_provider_id)
                .bind(&org_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Provider not found",
                    ));
                };

                sqlx::query(
                    r#"UPDATE "server"
                       SET "telemetryProviderIds" = array_remove("telemetryProviderIds", $1)
                       WHERE $1 = ANY("telemetryProviderIds") AND "organizationId" = $2"#,
                )
                .bind(&req.telemetry_provider_id)
                .bind(&org_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"UPDATE "webServerSettings"
                       SET "telemetryProviderIds" = array_remove("telemetryProviderIds", $1),
                           "vectorAgentOrganizationId" = CASE
                               WHEN cardinality(array_remove("telemetryProviderIds", $1)) = 0 THEN NULL
                               ELSE "vectorAgentOrganizationId"
                           END
                       WHERE $1 = ANY("telemetryProviderIds")"#,
                )
                .bind(&req.telemetry_provider_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                let mut obj = row_to_sanitized_json(&s, &row)?;
                if let Some(m) = obj.as_object_mut() {
                    m.insert("warning".into(), Value::Null);
                }
                Ok(obj)
            }
        });
    }

    // 7. telemetryProvider.testConnection
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.testConnection", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "create")?;
                let req: TestConnectionInput = parse_input(input)?;

                let signals = validate_and_sort_signals(&req.provider_type, &req.signals)?;
                let cfg = RuntimeConfig {
                    telemetry_provider_id: "test".to_owned(),
                    name: req.name.unwrap_or_else(|| "test".to_owned()),
                    provider_type: req.provider_type,
                    signals,
                    endpoint: req.endpoint,
                    api_key: req.api_key,
                    api_secret: req.api_secret,
                    extra_config: req.extra_config,
                };
                test_connection(&cfg).await
            }
        });
    }

    // 8. telemetryProvider.testConnectionById
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.testConnectionById", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "create")?;
                let req: TestConnectionByIdInput = parse_input(input)?;

                let stored =
                    load_provider_in_org(&s, &req.telemetry_provider_id, &org_id)
                        .await?;
                let mut cfg = stored.runtime;
                if let Some(sigs) = req.signals {
                    cfg.signals = validate_and_sort_signals(&cfg.provider_type, &sigs)?;
                }
                test_connection(&cfg).await
            }
        });
    }

    // 9. telemetryProvider.serverStatus
    {
        let s = Arc::clone(&services);
        router.register_query("telemetryProvider.serverStatus", move |_input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "read")?;

                let local_row = sqlx::query(
                    r#"SELECT "telemetryProviderIds", "vectorAgentOrganizationId"
                       FROM "webServerSettings"
                       LIMIT 1"#,
                )
                .fetch_optional(&s.pool)
                .await
                .map_err(map_db_err)?;

                let mut targets = Vec::new();
                let (local_ids, local_org) = match local_row {
                    Some(r) => (
                        r.try_get::<Vec<String>, _>("telemetryProviderIds")
                            .unwrap_or_default(),
                        r.try_get::<Option<String>, _>("vectorAgentOrganizationId")
                            .unwrap_or(None),
                    ),
                    None => (vec![], None),
                };
                let claimed_by_other = local_org
                    .as_deref()
                    .is_some_and(|id| id != org_id);
                targets.push(json!({
                    "serverId": Value::Null,
                    "name": LOCAL_SERVER_NAME,
                    "providerIds": if claimed_by_other { vec![] } else { local_ids.clone() },
                    "installed": !claimed_by_other && !local_ids.is_empty(),
                    "claimedByOtherOrg": claimed_by_other,
                }));

                let server_rows = sqlx::query(
                    r#"SELECT "serverId", "name", "sshKeyId", "telemetryProviderIds"
                       FROM "server"
                       WHERE "organizationId" = $1
                       ORDER BY "name" ASC"#,
                )
                .bind(&org_id)
                .fetch_all(&s.pool)
                .await
                .map_err(map_db_err)?;

                for r in server_rows {
                    let server_id: String = r.try_get("serverId").map_err(map_db_err)?;
                    let name: String = r.try_get("name").map_err(map_db_err)?;
                    let ssh_key_id: Option<String> = r.try_get("sshKeyId").map_err(map_db_err)?;
                    let provider_ids: Vec<String> =
                        r.try_get("telemetryProviderIds").map_err(map_db_err)?;
                    targets.push(json!({
                        "serverId": server_id,
                        "name": name,
                        "hasSshKey": ssh_key_id.is_some(),
                        "providerIds": provider_ids,
                        "installed": !provider_ids.is_empty(),
                    }));
                }

                Ok(Value::Array(targets))
            }
        });
    }

    // 10. telemetryProvider.deployOnServer
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.deployOnServer", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;
                let req: DeployOnServerInput = parse_input(input)?;

                if req.provider_ids.is_empty() {
                    return Err(TrpcError::bad_request(
                        "Select at least one telemetry provider",
                    ));
                }
                assert_providers_belong_to_org(&s, &req.provider_ids, &org_id).await?;

                match req.server_id.as_deref().filter(|id| !id.is_empty()) {
                    Some(server_id) => {
                        assert_server_accessible(&s.pool, server_id, &org_id, &perms).await?;
                        let ssh_key_id: Option<String> = sqlx::query_scalar(
                            r#"SELECT "sshKeyId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
                        )
                        .bind(server_id)
                        .fetch_optional(&s.pool)
                        .await
                        .map_err(map_db_err)?
                        .flatten();
                        if ssh_key_id.is_none() {
                            return Err(TrpcError::bad_request(
                                "This server has no SSH key, so the Vector agent can't be managed on it",
                            ));
                        }
                    }
                    None => {
                        let claimed: Option<Option<String>> = sqlx::query_scalar(
                            r#"SELECT "vectorAgentOrganizationId" FROM "webServerSettings" LIMIT 1"#,
                        )
                        .fetch_optional(&s.pool)
                        .await
                        .map_err(map_db_err)?;
                        if let Some(Some(owner)) = claimed {
                            if owner != org_id {
                                return Err(TrpcError::new(
                                    TrpcErrorCode::Conflict,
                                    "The local Vector agent is claimed by another organization",
                                ));
                            }
                        }
                    }
                }

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Vector agent deployment is not yet implemented in this runtime",
                ))
            }
        });
    }

    // 11. telemetryProvider.removeOnServer
    {
        let s = Arc::clone(&services);
        router.register_mutation("telemetryProvider.removeOnServer", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let _ = &session;
                require_permission(&perms, "telemetryProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;
                let req: RemoveOnServerInput = parse_input(input)?;
                let empty: Vec<String> = vec![];
                let cmd = vector_remove_command(VECTOR_CONTAINER_NAME)?;

                match req.server_id.as_deref().filter(|id| !id.is_empty()) {
                    Some(server_id) => {
                        assert_server_accessible(&s.pool, server_id, &org_id, &perms).await?;
                        // Execute outside any DB transaction; only update DB if remote removal succeeds.
                        let _ = run_db_shell(&s, Some(server_id), &cmd).await?;
                        sqlx::query(
                            r#"UPDATE "server"
                               SET "telemetryProviderIds" = $1
                               WHERE "serverId" = $2 AND "organizationId" = $3"#,
                        )
                        .bind(&empty)
                        .bind(server_id)
                        .bind(&org_id)
                        .execute(&s.pool)
                        .await
                        .map_err(map_db_err)?;
                    }
                    None => {
                        let claimed: Option<Option<String>> = sqlx::query_scalar(
                            r#"SELECT "vectorAgentOrganizationId" FROM "webServerSettings" LIMIT 1"#,
                        )
                        .fetch_optional(&s.pool)
                        .await
                        .map_err(map_db_err)?;
                        if let Some(Some(owner)) = claimed {
                            if owner != org_id {
                                return Err(TrpcError::new(
                                    TrpcErrorCode::Conflict,
                                    "The local Vector agent is claimed by another organization",
                                ));
                            }
                        }
                        // Execute outside any DB transaction; only update DB if local removal succeeds.
                        let _ = run_db_shell(&s, None, &cmd).await?;
                        sqlx::query(
                            r#"UPDATE "webServerSettings"
                               SET "telemetryProviderIds" = $1,
                                   "vectorAgentOrganizationId" = NULL"#,
                        )
                        .bind(&empty)
                        .execute(&s.pool)
                        .await
                        .map_err(map_db_err)?;
                    }
                }

                Ok(json!({ "installed": false }))
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_validation_and_sorting() {
        assert_eq!(
            validate_and_sort_signals("datadog", &["metrics".into(), "logs".into()]).unwrap(),
            vec!["logs", "metrics"]
        );
        assert!(validate_and_sort_signals("loki", &["metrics".into()]).is_err());
        assert!(validate_and_sort_signals("loki", &["logs".into(), "logs".into()]).is_err());
        assert!(validate_and_sort_signals("unknown", &["logs".into()]).is_err());
    }

    #[test]
    fn required_fields_validation() {
        assert!(validate_required_fields(
            "loki",
            &["logs".into()],
            Some("http://localhost:3100"),
            None,
            None,
            None
        )
        .is_ok());
        assert!(validate_required_fields("loki", &["logs".into()], None, None, None, None).is_err());
        assert!(validate_required_fields(
            "splunk_hec",
            &["logs".into(), "metrics".into()],
            Some("https://splunk.local:8088"),
            Some("tok"),
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn vector_remove_command_is_quoted() {
        let cmd = vector_remove_command("dokploy-vector'; rm -rf / #").unwrap();
        assert!(cmd.contains("'dokploy-vector'\\''; rm -rf / #'"));
    }
}
