//! Port of upstream `dnsProvider` tRPC router (11 procedures).
//!
//! Procedures ported:
//! - `dnsProvider.all`
//! - `dnsProvider.one`
//! - `dnsProvider.create`
//! - `dnsProvider.update`
//! - `dnsProvider.remove`
//! - `dnsProvider.testConnection`
//! - `dnsProvider.listZones`
//! - `dnsProvider.listRecords`
//! - `dnsProvider.createRecord`
//! - `dnsProvider.updateRecord`
//! - `dnsProvider.deleteRecord`
//!
//! Security invariants:
//! - `dns_provider.config` contains credentials/tokens and is encrypted as a JSON
//!   wrapper `{"__enc":"enc:v1:..."}` using `FieldCipher` on every write.
//! - Plaintext AND encrypted secrets are NEVER returned by `all`, `one`, `create`,
//!   `update`, or `remove`. Sensitive fields are replaced with `********` on reads.
//! - Any user-supplied `apiBaseUrl` is validated via
//!   [`crate::api::git_http::validate_outbound_url`] (with `allow_http = true`) on
//!   write and before every outbound request, blocking cloud metadata endpoints
//!   and non-canonical numeric IPv4 forms while allowing LAN/loopback/Tailscale.
//! - All outbound HTTP requests use [`crate::api::git_http::build_http_client`]
//!   with redirects disabled and a 15-second timeout, and log `err.without_url()`.
//! - `zoneId` and `recordId` are validated against path traversal/injection before
//!   interpolation into URLs.
//! - `create`, `update`, `remove`, `createRecord`, `updateRecord`, and
//!   `deleteRecord` enforce `require_sensitive_verification`.
//! - Cross-org lookups/mutations return `NOT_FOUND`.
//! - No DB transaction is held across outbound HTTP calls.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, validate_outbound_url};

const DNS_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_SECRET_MASK: &str = "********";
const ENC_WRAPPER_KEY: &str = "__enc";
const MAX_NAME_LEN: usize = 64;
const MAX_SEGMENT_LEN: usize = 255;

const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
const PORKBUN_API: &str = "https://api.porkbun.com/api/json/v3";
const INFOMANIAK_API: &str = "https://api.infomaniak.com";
const ROUTE53_API: &str = "https://route53.amazonaws.com";

const PROXIABLE_RECORD_TYPES: &[&str] = &["A", "AAAA", "CNAME"];
const VALID_RECORD_TYPES: &[&str] = &["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR"];
const OVH_ENDPOINTS: &[(&str, &str)] = &[
    ("ovh-eu", "https://eu.api.ovh.com/1.0"),
    ("ovh-ca", "https://ca.api.ovh.com/1.0"),
    ("ovh-us", "https://api.us.ovhcloud.com/1.0"),
    ("kimsufi-eu", "https://eu.api.kimsufi.com/1.0"),
    ("kimsufi-ca", "https://ca.api.kimsufi.com/1.0"),
    ("soyoustart-eu", "https://eu.api.soyoustart.com/1.0"),
    ("soyoustart-ca", "https://ca.api.soyoustart.com/1.0"),
];

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Input & config types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "providerType", rename_all = "lowercase")]
enum DnsProviderConfig {
    Cloudflare(CloudflareConfig),
    Route53(Route53Config),
    Porkbun(PorkbunConfig),
    Infomaniak(InfomaniakConfig),
    Ovh(OvhConfig),
}

impl DnsProviderConfig {
    fn provider_type(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "cloudflare",
            Self::Route53(_) => "route53",
            Self::Porkbun(_) => "porkbun",
            Self::Infomaniak(_) => "infomaniak",
            Self::Ovh(_) => "ovh",
        }
    }

    fn api_base_url(&self) -> Option<&str> {
        match self {
            Self::Cloudflare(c) => c.api_base_url.as_deref(),
            Self::Route53(c) => c.api_base_url.as_deref(),
            Self::Porkbun(c) => c.api_base_url.as_deref(),
            Self::Infomaniak(c) => c.api_base_url.as_deref(),
            Self::Ovh(c) => c.api_base_url.as_deref(),
        }
    }

    fn trim_fields(&mut self) {
        fn trim_opt(o: &mut Option<String>) {
            *o = o.take().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        }
        match self {
            Self::Cloudflare(c) => {
                c.api_token = c.api_token.trim().to_owned();
                trim_opt(&mut c.api_base_url);
            }
            Self::Route53(c) => {
                c.access_key_id = c.access_key_id.trim().to_owned();
                c.secret_access_key = c.secret_access_key.trim().to_owned();
                trim_opt(&mut c.api_base_url);
            }
            Self::Porkbun(c) => {
                c.api_key = c.api_key.trim().to_owned();
                c.secret_api_key = c.secret_api_key.trim().to_owned();
                trim_opt(&mut c.api_base_url);
            }
            Self::Infomaniak(c) => {
                c.api_token = c.api_token.trim().to_owned();
                trim_opt(&mut c.api_base_url);
            }
            Self::Ovh(c) => {
                c.endpoint = c.endpoint.trim().to_owned();
                c.application_key = c.application_key.trim().to_owned();
                c.application_secret = c.application_secret.trim().to_owned();
                c.consumer_key = c.consumer_key.trim().to_owned();
                trim_opt(&mut c.zone);
                trim_opt(&mut c.api_base_url);
            }
        }
    }

    fn validate(&self) -> Result<(), TrpcError> {
        let non_empty = |v: &str, field: &str| -> Result<(), TrpcError> {
            if v.trim().is_empty() {
                return Err(TrpcError::bad_request(format!("{field} is required")));
            }
            Ok(())
        };
        match self {
            Self::Cloudflare(c) => non_empty(&c.api_token, "apiToken")?,
            Self::Route53(c) => {
                non_empty(&c.access_key_id, "accessKeyId")?;
                non_empty(&c.secret_access_key, "secretAccessKey")?;
            }
            Self::Porkbun(c) => {
                non_empty(&c.api_key, "apiKey")?;
                non_empty(&c.secret_api_key, "secretApiKey")?;
            }
            Self::Infomaniak(c) => non_empty(&c.api_token, "apiToken")?,
            Self::Ovh(c) => {
                if !OVH_ENDPOINTS.iter().any(|(k, _)| *k == c.endpoint.as_str()) {
                    return Err(TrpcError::bad_request("Unsupported OVH endpoint"));
                }
                non_empty(&c.application_key, "applicationKey")?;
                non_empty(&c.application_secret, "applicationSecret")?;
                non_empty(&c.consumer_key, "consumerKey")?;
                if let Some(zone) = &c.zone {
                    validate_path_segment(zone, "zone")?;
                }
            }
        }
        Ok(())
    }

    fn masked(&self) -> Value {
        match self {
            Self::Cloudflare(c) => {
                let mut m = Map::new();
                m.insert("providerType".into(), json!("cloudflare"));
                m.insert(
                    "apiToken".into(),
                    json!(if c.api_token.is_empty() {
                        ""
                    } else {
                        DNS_SECRET_MASK
                    }),
                );
                if let Some(u) = &c.api_base_url {
                    m.insert("apiBaseUrl".into(), json!(u));
                }
                Value::Object(m)
            }
            Self::Route53(c) => {
                let mut m = Map::new();
                m.insert("providerType".into(), json!("route53"));
                m.insert("accessKeyId".into(), json!(c.access_key_id));
                m.insert(
                    "secretAccessKey".into(),
                    json!(if c.secret_access_key.is_empty() {
                        ""
                    } else {
                        DNS_SECRET_MASK
                    }),
                );
                if let Some(u) = &c.api_base_url {
                    m.insert("apiBaseUrl".into(), json!(u));
                }
                Value::Object(m)
            }
            Self::Porkbun(c) => {
                let mut m = Map::new();
                m.insert("providerType".into(), json!("porkbun"));
                m.insert("apiKey".into(), json!(c.api_key));
                m.insert(
                    "secretApiKey".into(),
                    json!(if c.secret_api_key.is_empty() {
                        ""
                    } else {
                        DNS_SECRET_MASK
                    }),
                );
                if let Some(u) = &c.api_base_url {
                    m.insert("apiBaseUrl".into(), json!(u));
                }
                Value::Object(m)
            }
            Self::Infomaniak(c) => {
                let mut m = Map::new();
                m.insert("providerType".into(), json!("infomaniak"));
                m.insert(
                    "apiToken".into(),
                    json!(if c.api_token.is_empty() {
                        ""
                    } else {
                        DNS_SECRET_MASK
                    }),
                );
                if let Some(u) = &c.api_base_url {
                    m.insert("apiBaseUrl".into(), json!(u));
                }
                Value::Object(m)
            }
            Self::Ovh(c) => {
                let mut m = Map::new();
                m.insert("providerType".into(), json!("ovh"));
                m.insert("endpoint".into(), json!(c.endpoint));
                m.insert("applicationKey".into(), json!(c.application_key));
                m.insert(
                    "applicationSecret".into(),
                    json!(if c.application_secret.is_empty() {
                        ""
                    } else {
                        DNS_SECRET_MASK
                    }),
                );
                m.insert(
                    "consumerKey".into(),
                    json!(if c.consumer_key.is_empty() {
                        ""
                    } else {
                        DNS_SECRET_MASK
                    }),
                );
                if let Some(z) = &c.zone {
                    m.insert("zone".into(), json!(z));
                }
                if let Some(u) = &c.api_base_url {
                    m.insert("apiBaseUrl".into(), json!(u));
                }
                Value::Object(m)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudflareConfig {
    api_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Route53Config {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PorkbunConfig {
    api_key: String,
    secret_api_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InfomaniakConfig {
    api_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_base_url: Option<String>,
}

fn default_ovh_endpoint() -> String {
    "ovh-eu".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OvhConfig {
    #[serde(default = "default_ovh_endpoint")]
    endpoint: String,
    application_key: String,
    application_secret: String,
    consumer_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_base_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDnsProviderInput {
    name: String,
    config: DnsProviderConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDnsProviderInput {
    dns_provider_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    config: Option<Option<DnsProviderConfig>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnsProviderIdInput {
    dns_provider_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestDnsProviderInput {
    #[serde(default)]
    dns_provider_id: Option<String>,
    #[serde(default)]
    config: Option<DnsProviderConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListDnsRecordsInput {
    dns_provider_id: String,
    zone_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDnsRecordInput {
    dns_provider_id: String,
    zone_id: String,
    #[serde(rename = "type")]
    record_type: String,
    name: String,
    content: String,
    #[serde(default)]
    ttl: Option<i32>,
    #[serde(default)]
    proxied: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDnsRecordInput {
    dns_provider_id: String,
    zone_id: String,
    record_id: String,
    #[serde(rename = "type")]
    record_type: String,
    name: String,
    content: String,
    #[serde(default)]
    ttl: Option<i32>,
    #[serde(default)]
    proxied: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteDnsRecordInput {
    dns_provider_id: String,
    zone_id: String,
    record_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnsZone {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnsRecord {
    id: String,
    #[serde(rename = "type")]
    record_type: String,
    name: String,
    content: String,
    ttl: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxied: Option<bool>,
}

#[derive(Debug, Clone)]
struct DnsRecordInput {
    zone_id: String,
    record_type: String,
    name: String,
    content: String,
    ttl: Option<i32>,
    proxied: Option<bool>,
}

// ---------------------------------------------------------------------------
// Validation & crypto helpers
// ---------------------------------------------------------------------------

fn validate_provider_name(name: &str) -> Result<&str, TrpcError> {
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(TrpcError::bad_request(
            "Name can only contain letters, numbers, dashes and underscores (1-64 chars)",
        ));
    }
    Ok(name)
}

fn validate_path_segment<'a>(value: &'a str, label: &str) -> Result<&'a str, TrpcError> {
    if value.is_empty()
        || value.len() > MAX_SEGMENT_LEN
        || value == "."
        || value == ".."
        || value.contains("..")
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || value
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%' | b'@'))
    {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    }
    Ok(value)
}

fn validate_record_type(raw: &str) -> Result<&str, TrpcError> {
    if !VALID_RECORD_TYPES.contains(&raw) {
        return Err(TrpcError::bad_request("Unsupported DNS record type"));
    }
    Ok(raw)
}

fn validate_record_fields(
    record_type: &str,
    name: &str,
    content: &str,
    ttl: Option<i32>,
) -> Result<(), TrpcError> {
    validate_record_type(record_type)?;
    if name.trim().is_empty() || name.bytes().any(|b| b.is_ascii_control()) {
        return Err(TrpcError::bad_request("Invalid record name"));
    }
    if content.trim().is_empty() || content.bytes().any(|b| b == 0) {
        return Err(TrpcError::bad_request("Invalid record content"));
    }
    if let Some(t) = ttl {
        if t <= 0 {
            return Err(TrpcError::bad_request("TTL must be positive"));
        }
    }
    Ok(())
}

async fn validate_config_endpoint(config: &DnsProviderConfig) -> Result<(), TrpcError> {
    if let Some(base_url) = config.api_base_url() {
        validate_outbound_url(base_url, true).await?;
    }
    Ok(())
}

fn resolve_base_url(override_url: Option<&str>, default_url: &str) -> String {
    override_url
        .map(|u| u.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| default_url.trim_end_matches('/').to_owned())
}

fn encrypt_config(services: &AppServices, config: &DnsProviderConfig) -> Result<Value, TrpcError> {
    let raw = serde_json::to_string(config).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to serialize DNS provider config",
        )
    })?;
    let encrypted = services.cipher.encrypt(&raw).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt DNS provider config",
        )
    })?;
    Ok(json!({ ENC_WRAPPER_KEY: encrypted }))
}

fn decrypt_config(services: &AppServices, stored: &Value) -> Result<DnsProviderConfig, TrpcError> {
    let ciphertext = stored
        .get(ENC_WRAPPER_KEY)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Stored DNS provider config is not encrypted",
            )
        })?;
    let plaintext = services.cipher.decrypt(ciphertext).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to decrypt stored DNS provider credentials",
        )
    })?;
    serde_json::from_str(&plaintext).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to parse stored DNS provider config",
        )
    })
}

fn merge_dns_config(
    mut incoming: DnsProviderConfig,
    existing: &DnsProviderConfig,
) -> Result<DnsProviderConfig, TrpcError> {
    incoming.trim_fields();
    let mismatch_err = || {
        TrpcError::bad_request(
            "Credentials must be re-entered when changing the provider type",
        )
    };
    match (&mut incoming, existing) {
        (DnsProviderConfig::Cloudflare(inc), DnsProviderConfig::Cloudflare(ex)) => {
            if inc.api_token == DNS_SECRET_MASK {
                inc.api_token = ex.api_token.clone();
            }
        }
        (DnsProviderConfig::Cloudflare(inc), _) if inc.api_token == DNS_SECRET_MASK => {
            return Err(mismatch_err());
        }
        (DnsProviderConfig::Route53(inc), DnsProviderConfig::Route53(ex)) => {
            if inc.secret_access_key == DNS_SECRET_MASK {
                inc.secret_access_key = ex.secret_access_key.clone();
            }
        }
        (DnsProviderConfig::Route53(inc), _) if inc.secret_access_key == DNS_SECRET_MASK => {
            return Err(mismatch_err());
        }
        (DnsProviderConfig::Porkbun(inc), DnsProviderConfig::Porkbun(ex)) => {
            if inc.secret_api_key == DNS_SECRET_MASK {
                inc.secret_api_key = ex.secret_api_key.clone();
            }
        }
        (DnsProviderConfig::Porkbun(inc), _) if inc.secret_api_key == DNS_SECRET_MASK => {
            return Err(mismatch_err());
        }
        (DnsProviderConfig::Infomaniak(inc), DnsProviderConfig::Infomaniak(ex)) => {
            if inc.api_token == DNS_SECRET_MASK {
                inc.api_token = ex.api_token.clone();
            }
        }
        (DnsProviderConfig::Infomaniak(inc), _) if inc.api_token == DNS_SECRET_MASK => {
            return Err(mismatch_err());
        }
        (DnsProviderConfig::Ovh(inc), DnsProviderConfig::Ovh(ex)) => {
            if inc.application_secret == DNS_SECRET_MASK {
                inc.application_secret = ex.application_secret.clone();
            }
            if inc.consumer_key == DNS_SECRET_MASK {
                inc.consumer_key = ex.consumer_key.clone();
            }
        }
        (DnsProviderConfig::Ovh(inc), _)
            if inc.application_secret == DNS_SECRET_MASK || inc.consumer_key == DNS_SECRET_MASK =>
        {
            return Err(mismatch_err());
        }
        _ => {}
    }
    Ok(incoming)
}

fn map_dns_db_err(err: sqlx::Error, name: &str) -> TrpcError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505")
            || db_err.constraint() == Some("dns_provider_org_name_idx")
        {
            return TrpcError::new(
                TrpcErrorCode::Conflict,
                format!("A DNS provider named \"{name}\" already exists in this organization"),
            );
        }
    }
    map_db_err(err)
}

fn provider_row_to_json(services: &AppServices, row: &PgRow) -> Result<Value, TrpcError> {
    let raw_config: Value = row.get("config");
    let config = decrypt_config(services, &raw_config)?;
    Ok(json!({
        "dnsProviderId": row.get::<String, _>("dnsProviderId"),
        "name": row.get::<String, _>("name"),
        "providerType": row.get::<String, _>("providerType"),
        "config": config.masked(),
        "organizationId": row.get::<String, _>("organizationId"),
        "createdAt": row.get::<String, _>("createdAt"),
    }))
}

async fn find_provider_in_org(
    services: &AppServices,
    dns_provider_id: &str,
    org_id: &str,
) -> Result<(PgRow, DnsProviderConfig), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT "dnsProviderId", "name", "providerType"::text AS "providerType",
               "config", "organizationId", "createdAt"
        FROM "dns_provider"
        WHERE "dnsProviderId" = $1 AND "organizationId" = $2
        "#,
    )
    .bind(dns_provider_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "DNS provider not found"))?;

    let raw_config: Value = row.get("config");
    let config = decrypt_config(services, &raw_config)?;
    Ok((row, config))
}

fn http_err(provider: &str, err: reqwest::Error) -> TrpcError {
    tracing::warn!(provider, error = %err.without_url(), "DNS provider HTTP request failed");
    TrpcError::bad_request(format!("{provider}: request failed"))
}

// ---------------------------------------------------------------------------
// Cloudflare client
// ---------------------------------------------------------------------------

fn cf_inline_priority(record_type: &str, content: &str, priority: Option<i64>) -> String {
    if record_type == "MX" {
        if let Some(p) = priority {
            return format!("{p} {content}");
        }
    }
    content.to_owned()
}

fn cf_build_value(record_type: &str, content: &str) -> Result<Map<String, Value>, TrpcError> {
    let value = content.trim();
    let mut out = Map::new();
    match record_type {
        "MX" => {
            if let Some((prio, rest)) = value.split_once(char::is_whitespace) {
                if let Ok(p) = prio.parse::<i64>() {
                    out.insert("content".into(), json!(rest.trim()));
                    out.insert("priority".into(), json!(p));
                    return Ok(out);
                }
            }
            out.insert("content".into(), json!(value));
            out.insert("priority".into(), json!(10));
        }
        "SRV" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(TrpcError::bad_request(
                    "Cloudflare: an SRV value must be \"priority weight port target\"",
                ));
            }
            let p: i64 = parts[0]
                .parse()
                .map_err(|_| TrpcError::bad_request("Cloudflare: invalid SRV priority"))?;
            let w: i64 = parts[1]
                .parse()
                .map_err(|_| TrpcError::bad_request("Cloudflare: invalid SRV weight"))?;
            let port: i64 = parts[2]
                .parse()
                .map_err(|_| TrpcError::bad_request("Cloudflare: invalid SRV port"))?;
            out.insert(
                "data".into(),
                json!({ "priority": p, "weight": w, "port": port, "target": parts[3] }),
            );
        }
        "CAA" => {
            let parts: Vec<&str> = value.splitn(3, char::is_whitespace).collect();
            if parts.len() != 3 {
                return Err(TrpcError::bad_request(
                    "Cloudflare: a CAA value must be `flags tag \"value\"`",
                ));
            }
            let flags: i64 = parts[0]
                .parse()
                .map_err(|_| TrpcError::bad_request("Cloudflare: invalid CAA flags"))?;
            let val = parts[2].trim().trim_matches('"');
            out.insert(
                "data".into(),
                json!({ "flags": flags, "tag": parts[1].trim(), "value": val }),
            );
        }
        _ => {
            out.insert("content".into(), json!(value));
        }
    }
    Ok(out)
}

async fn cf_fetch(
    client: &Client,
    cfg: &CloudflareConfig,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, TrpcError> {
    let base = resolve_base_url(cfg.api_base_url.as_deref(), CLOUDFLARE_API);
    let url = format!("{base}{path}");
    let mut req = client
        .request(method, &url)
        .bearer_auth(cfg.api_token.trim())
        .header("Content-Type", "application/json");
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().await.map_err(|e| http_err("Cloudflare", e))?;
    let status = resp.status();
    let payload: Value = resp
        .json()
        .await
        .map_err(|_| TrpcError::bad_request("Cloudflare: invalid JSON response"))?;
    let success = payload.get("success").and_then(Value::as_bool).unwrap_or(false);
    if !status.is_success() || !success {
        let detail = payload
            .get("errors")
            .and_then(Value::as_array)
            .map(|errs| {
                errs.iter()
                    .filter_map(|e| e.get("message").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        return Err(TrpcError::bad_request(if detail.is_empty() {
            format!("Cloudflare: request to {path} failed (status {status})")
        } else {
            format!("Cloudflare: request to {path} failed: {detail}")
        }));
    }
    Ok(payload.get("result").cloned().unwrap_or(Value::Null))
}

async fn cf_list_zones(client: &Client, cfg: &CloudflareConfig) -> Result<Vec<DnsZone>, TrpcError> {
    let mut zones = Vec::new();
    let mut page = 1usize;
    loop {
        let result = cf_fetch(
            client,
            cfg,
            reqwest::Method::GET,
            &format!("/zones?per_page=50&page={page}"),
            None,
        )
        .await?;
        let items = result.as_array().cloned().unwrap_or_default();
        let len = items.len();
        for z in items {
            if let (Some(id), Some(name)) = (
                z.get("id").and_then(Value::as_str),
                z.get("name").and_then(Value::as_str),
            ) {
                zones.push(DnsZone {
                    id: id.to_owned(),
                    name: name.to_owned(),
                });
            }
        }
        if len < 50 {
            break;
        }
        page += 1;
    }
    Ok(zones)
}

async fn cf_list_records(
    client: &Client,
    cfg: &CloudflareConfig,
    zone_id: &str,
) -> Result<Vec<DnsRecord>, TrpcError> {
    let enc_zone = urlencoding::encode(zone_id);
    let mut records = Vec::new();
    let mut page = 1usize;
    loop {
        let result = cf_fetch(
            client,
            cfg,
            reqwest::Method::GET,
            &format!("/zones/{enc_zone}/dns_records?per_page=50&page={page}"),
            None,
        )
        .await?;
        let items = result.as_array().cloned().unwrap_or_default();
        let len = items.len();
        for r in items {
            let rtype = r.get("type").and_then(Value::as_str).unwrap_or_default();
            let content = r.get("content").and_then(Value::as_str).unwrap_or_default();
            let priority = r.get("priority").and_then(Value::as_i64);
            records.push(DnsRecord {
                id: r.get("id").and_then(Value::as_str).unwrap_or_default().to_owned(),
                record_type: rtype.to_owned(),
                name: r.get("name").and_then(Value::as_str).unwrap_or_default().to_owned(),
                content: cf_inline_priority(rtype, content, priority),
                ttl: r.get("ttl").and_then(Value::as_i64).unwrap_or(1),
                proxied: r.get("proxied").and_then(Value::as_bool),
            });
        }
        if len < 50 {
            break;
        }
        page += 1;
    }
    Ok(records)
}

async fn cf_upsert_record(
    client: &Client,
    cfg: &CloudflareConfig,
    record: &DnsRecordInput,
) -> Result<String, TrpcError> {
    let enc_zone = urlencoding::encode(&record.zone_id);
    let built = cf_build_value(&record.record_type, &record.content)?;
    let mut payload = built.clone();
    payload.insert("type".into(), json!(record.record_type));
    payload.insert("name".into(), json!(record.name));
    payload.insert("ttl".into(), json!(record.ttl.unwrap_or(1)));
    if let Some(proxied) = record.proxied {
        if PROXIABLE_RECORD_TYPES.contains(&record.record_type.as_str()) {
            payload.insert("proxied".into(), json!(proxied));
        }
    }

    let existing = cf_fetch(
        client,
        cfg,
        reqwest::Method::GET,
        &format!(
            "/zones/{enc_zone}/dns_records?type={}&name={}",
            urlencoding::encode(&record.record_type),
            urlencoding::encode(&record.name)
        ),
        None,
    )
    .await?;

    let existing_id = existing.as_array().and_then(|arr| {
        arr.iter().find_map(|r| {
            let id = r.get("id").and_then(Value::as_str)?;
            if let Some(Value::Object(built_data)) = built.get("data") {
                let r_data = r.get("data").and_then(Value::as_object)?;
                if built_data.iter().all(|(k, v)| r_data.get(k) == Some(v)) {
                    return Some(id.to_owned());
                }
                return None;
            }
            let r_content = r.get("content").and_then(Value::as_str).unwrap_or_default();
            let r_prio = r.get("priority").and_then(Value::as_i64);
            let b_content = built
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_else(|| record.content.trim());
            let b_prio = built.get("priority").and_then(Value::as_i64);
            if cf_inline_priority(&record.record_type, r_content, r_prio)
                == cf_inline_priority(&record.record_type, b_content, b_prio)
            {
                Some(id.to_owned())
            } else {
                None
            }
        })
    });

    if let Some(id) = existing_id {
        let enc_id = urlencoding::encode(&id);
        let updated = cf_fetch(
            client,
            cfg,
            reqwest::Method::PUT,
            &format!("/zones/{enc_zone}/dns_records/{enc_id}"),
            Some(Value::Object(payload)),
        )
        .await?;
        return Ok(updated
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_owned());
    }

    let created = cf_fetch(
        client,
        cfg,
        reqwest::Method::POST,
        &format!("/zones/{enc_zone}/dns_records"),
        Some(Value::Object(payload)),
    )
    .await?;
    Ok(created
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| TrpcError::bad_request("Cloudflare: missing record id in response"))?
        .to_owned())
}

async fn cf_update_record(
    client: &Client,
    cfg: &CloudflareConfig,
    zone_id: &str,
    record_id: &str,
    record: &DnsRecordInput,
) -> Result<String, TrpcError> {
    let enc_zone = urlencoding::encode(zone_id);
    let enc_id = urlencoding::encode(record_id);
    let mut payload = cf_build_value(&record.record_type, &record.content)?;
    payload.insert("type".into(), json!(record.record_type));
    payload.insert("name".into(), json!(record.name));
    payload.insert("ttl".into(), json!(record.ttl.unwrap_or(1)));
    if let Some(proxied) = record.proxied {
        if PROXIABLE_RECORD_TYPES.contains(&record.record_type.as_str()) {
            payload.insert("proxied".into(), json!(proxied));
        }
    }
    let updated = cf_fetch(
        client,
        cfg,
        reqwest::Method::PUT,
        &format!("/zones/{enc_zone}/dns_records/{enc_id}"),
        Some(Value::Object(payload)),
    )
    .await?;
    Ok(updated
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(record_id)
        .to_owned())
}

async fn cf_delete_record(
    client: &Client,
    cfg: &CloudflareConfig,
    zone_id: &str,
    record_id: &str,
) -> Result<(), TrpcError> {
    let enc_zone = urlencoding::encode(zone_id);
    let enc_id = urlencoding::encode(record_id);
    cf_fetch(
        client,
        cfg,
        reqwest::Method::DELETE,
        &format!("/zones/{enc_zone}/dns_records/{enc_id}"),
        None,
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Porkbun client
// ---------------------------------------------------------------------------

fn pb_to_subdomain(name: &str, domain: &str) -> String {
    if name == domain {
        return String::new();
    }
    let suffix = format!(".{domain}");
    name.strip_suffix(&suffix).unwrap_or(name).to_owned()
}

fn pb_inline_priority(record_type: &str, content: &str, prio: Option<&str>) -> String {
    if matches!(record_type, "MX" | "SRV") {
        if let Some(p) = prio.filter(|s| !s.is_empty()) {
            return format!("{p} {content}");
        }
    }
    content.to_owned()
}

fn pb_split_value(record_type: &str, content: &str) -> (String, Option<String>) {
    let value = content.trim();
    if matches!(record_type, "MX" | "SRV") {
        if let Some((prio, rest)) = value.split_once(char::is_whitespace) {
            if prio.bytes().all(|b| b.is_ascii_digit()) && !rest.trim().is_empty() {
                return (rest.trim().to_owned(), Some(prio.to_owned()));
            }
        }
    }
    (value.to_owned(), None)
}

async fn pb_fetch(
    client: &Client,
    cfg: &PorkbunConfig,
    path: &str,
    mut body: Map<String, Value>,
) -> Result<Value, TrpcError> {
    let base = resolve_base_url(cfg.api_base_url.as_deref(), PORKBUN_API);
    let url = format!("{base}{path}");
    body.insert("apikey".into(), json!(cfg.api_key));
    body.insert("secretapikey".into(), json!(cfg.secret_api_key));
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .json(&Value::Object(body))
        .send()
        .await
        .map_err(|e| http_err("Porkbun", e))?;
    let status = resp.status();
    let payload: Value = resp
        .json()
        .await
        .map_err(|_| TrpcError::bad_request("Porkbun: invalid JSON response"))?;
    let ok = payload.get("status").and_then(Value::as_str) == Some("SUCCESS");
    if !status.is_success() || !ok {
        let msg = payload.get("message").and_then(Value::as_str).unwrap_or("");
        return Err(TrpcError::bad_request(if msg.is_empty() {
            format!("Porkbun: request to {path} failed (status {status})")
        } else {
            format!("Porkbun: request to {path} failed: {msg}")
        }));
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Infomaniak client
// ---------------------------------------------------------------------------

fn ik_to_source(name: &str, zone: &str) -> String {
    let fqdn = name.trim_end_matches('.');
    if fqdn == zone {
        return ".".to_owned();
    }
    let suffix = format!(".{zone}");
    fqdn.strip_suffix(&suffix).unwrap_or(fqdn).to_owned()
}

fn ik_to_fqdn(source: &str, zone: &str) -> String {
    if matches!(source, "" | "." | "@") {
        zone.to_owned()
    } else {
        format!("{source}.{zone}")
    }
}

fn ik_unquote_target(target: &str) -> String {
    if target.len() >= 2 && target.starts_with('"') && target.ends_with('"') {
        if let Ok(Value::String(s)) = serde_json::from_str::<Value>(target) {
            return s;
        }
    }
    target.to_owned()
}

fn ik_quote_target(record_type: &str, content: &str) -> String {
    let val = content.trim();
    if record_type != "TXT" {
        return val.to_owned();
    }
    if val.starts_with('"') && val.ends_with('"') {
        val.to_owned()
    } else {
        serde_json::to_string(val).unwrap_or_else(|_| format!("\"{val}\""))
    }
}

async fn ik_request(
    client: &Client,
    cfg: &InfomaniakConfig,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, TrpcError> {
    let base = resolve_base_url(cfg.api_base_url.as_deref(), INFOMANIAK_API);
    let url = format!("{base}{path}");
    let mut req = client
        .request(method, &url)
        .bearer_auth(cfg.api_token.trim())
        .header("Content-Type", "application/json");
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().await.map_err(|e| http_err("Infomaniak", e))?;
    let status = resp.status();
    let payload: Value = resp
        .json()
        .await
        .map_err(|_| TrpcError::bad_request("Infomaniak: invalid JSON response"))?;
    let ok = payload.get("result").and_then(Value::as_str) == Some("success");
    if !status.is_success() || !ok {
        let detail = payload
            .get("error")
            .and_then(|e| {
                e.get("description")
                    .or_else(|| e.get("code"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        return Err(TrpcError::bad_request(if detail.is_empty() {
            format!("Infomaniak: request to {path} failed (status {status})")
        } else {
            format!("Infomaniak: request to {path} failed: {detail}")
        }));
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// OVH client (pure-Rust FIPS 180-4 SHA-1 for $1$<sha1> signing)
// ---------------------------------------------------------------------------

fn sha1_hex(input: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (input.len() as u64) * 8;
    let mut data = input.to_vec();
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

fn ovh_base_url(cfg: &OvhConfig) -> String {
    if let Some(u) = cfg.api_base_url.as_deref() {
        return u.trim_end_matches('/').to_owned();
    }
    OVH_ENDPOINTS
        .iter()
        .find(|(k, _)| *k == cfg.endpoint.as_str())
        .map(|(_, v)| (*v).to_owned())
        .unwrap_or_else(|| "https://eu.api.ovh.com/1.0".to_owned())
}

fn ovh_assert_zone(cfg: &OvhConfig, zone_id: &str) -> Result<(), TrpcError> {
    if let Some(allowed) = &cfg.zone {
        if zone_id != allowed {
            return Err(TrpcError::bad_request(format!(
                "OVH: this provider is restricted to the zone \"{allowed}\", not \"{zone_id}\""
            )));
        }
    }
    Ok(())
}

async fn ovh_fetch(
    client: &Client,
    cfg: &OvhConfig,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, TrpcError> {
    let base = ovh_base_url(cfg);
    let time_resp = client
        .get(format!("{base}/auth/time"))
        .send()
        .await
        .map_err(|e| http_err("OVH", e))?;
    let time_status = time_resp.status();
    let time_text = time_resp
        .text()
        .await
        .map_err(|_| TrpcError::bad_request("OVH: invalid time response"))?;
    let timestamp: i64 = if time_status.is_success() {
        time_text
            .trim()
            .parse()
            .map_err(|_| TrpcError::bad_request("OVH: could not read API server time"))?
    } else {
        return Err(TrpcError::bad_request(format!(
            "OVH: could not read API server time (status {time_status})"
        )));
    };

    let url = format!("{base}{path}");
    let body_str = match body {
        Some(v) => serde_json::to_string(v).unwrap_or_default(),
        None => String::new(),
    };
    let sig_input = format!(
        "{}+{}+{}+{}+{}+{}",
        cfg.application_secret,
        cfg.consumer_key,
        method.as_str(),
        url,
        body_str,
        timestamp
    );
    let signature = format!("$1${}", sha1_hex(sig_input.as_bytes()));

    let mut req = client
        .request(method.clone(), &url)
        .header("Content-Type", "application/json")
        .header("X-Ovh-Application", &cfg.application_key)
        .header("X-Ovh-Consumer", &cfg.consumer_key)
        .header("X-Ovh-Timestamp", timestamp.to_string())
        .header("X-Ovh-Signature", signature);
    if !body_str.is_empty() {
        req = req.body(body_str);
    }

    let resp = req.send().await.map_err(|e| http_err("OVH", e))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|_| TrpcError::bad_request("OVH: invalid response body"))?;
    let payload: Value = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::Null)
    };
    if !status.is_success() {
        let msg = payload.get("message").and_then(Value::as_str).unwrap_or("");
        return Err(TrpcError::bad_request(if msg.is_empty() {
            format!("OVH: request to {} {path} failed (status {status})", method.as_str())
        } else {
            format!("OVH: request to {} {path} failed: {msg}", method.as_str())
        }));
    }
    Ok(payload)
}

async fn ovh_refresh_zone(client: &Client, cfg: &OvhConfig, zone_id: &str) -> Result<(), TrpcError> {
    let enc_zone = urlencoding::encode(zone_id);
    ovh_fetch(
        client,
        cfg,
        reqwest::Method::POST,
        &format!("/domain/zone/{enc_zone}/refresh"),
        None,
    )
    .await
    .map(|_| ())
}

fn ovh_to_subdomain(name: &str, zone: &str) -> String {
    let fqdn = name.trim_end_matches('.');
    if fqdn == zone {
        return String::new();
    }
    let suffix = format!(".{zone}");
    fqdn.strip_suffix(&suffix).unwrap_or(fqdn).to_owned()
}

fn ovh_to_fqdn(sub: &str, zone: &str) -> String {
    if sub.is_empty() {
        zone.to_owned()
    } else {
        format!("{sub}.{zone}")
    }
}

// ---------------------------------------------------------------------------
// Route53 client (AWS SigV4 + minimal XML helpers)
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

fn extract_xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after_open = &rest[s + open.len()..];
        let Some(e) = after_open.find(&close) else {
            break;
        };
        out.push(&after_open[..e]);
        rest = &after_open[e + close.len()..];
    }
    out
}

fn r53_strip_zone_prefix(id: &str) -> &str {
    id.strip_prefix("/hostedzone/").unwrap_or(id)
}

fn r53_ensure_trailing_dot(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

fn r53_qualify_name(name: &str, zone_name: &str) -> String {
    let norm_zone = zone_name.trim().trim_end_matches('.');
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "@" || trimmed == "." {
        return norm_zone.to_owned();
    }
    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() || stripped == "@" {
        return norm_zone.to_owned();
    }
    let lower = stripped.to_ascii_lowercase();
    let lower_zone = norm_zone.to_ascii_lowercase();
    if lower == lower_zone || lower.ends_with(&format!(".{lower_zone}")) {
        stripped.to_owned()
    } else {
        format!("{stripped}.{norm_zone}")
    }
}

async fn r53_fetch(
    client: &Client,
    cfg: &Route53Config,
    method: reqwest::Method,
    path: &str,
    query: &str,
    body: &str,
) -> Result<String, TrpcError> {
    let base = resolve_base_url(cfg.api_base_url.as_deref(), ROUTE53_API);
    let url = if query.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{query}")
    };
    let parsed = reqwest::Url::parse(&url)
        .map_err(|_| TrpcError::bad_request("Route53: invalid URL"))?;
    let host = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or_default()),
        None => parsed.host_str().unwrap_or_default().to_owned(),
    };

    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let region = "us-east-1";
    let service = "route53";
    let payload_hash = sha256_hex(body.as_bytes());

    let canonical_headers = format!("host:{host}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-date";
    let canonical_request = format!(
        "{}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.as_str()
    );
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    );

    let mut req = client
        .request(method, &url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", authorization);
    if !body.is_empty() {
        req = req
            .header("Content-Type", "application/xml")
            .body(body.to_owned());
    }

    let resp = req.send().await.map_err(|e| http_err("Route53", e))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|_| TrpcError::bad_request("Route53: invalid response body"))?;
    if !status.is_success() {
        let msg = extract_xml_tag(&text, "Message").unwrap_or("");
        return Err(TrpcError::bad_request(if msg.is_empty() {
            format!("Route53: request to {path} failed (status {status})")
        } else {
            format!("Route53: request to {path} failed: {msg}")
        }));
    }
    Ok(text)
}

async fn r53_list_zones(client: &Client, cfg: &Route53Config) -> Result<Vec<DnsZone>, TrpcError> {
    let mut zones = Vec::new();
    let mut marker: Option<String> = None;
    loop {
        let query = match &marker {
            Some(m) => format!("marker={}&maxitems=100", urlencoding::encode(m)),
            None => "maxitems=100".to_owned(),
        };
        let xml = r53_fetch(client, cfg, reqwest::Method::GET, "/2013-04-01/hostedzone", &query, "").await?;
        for block in extract_xml_blocks(&xml, "HostedZone") {
            if let (Some(id), Some(name)) = (extract_xml_tag(block, "Id"), extract_xml_tag(block, "Name")) {
                zones.push(DnsZone {
                    id: r53_strip_zone_prefix(id).to_owned(),
                    name: name.trim_end_matches('.').to_owned(),
                });
            }
        }
        if extract_xml_tag(&xml, "IsTruncated") == Some("true") {
            marker = extract_xml_tag(&xml, "NextMarker").map(ToOwned::to_owned);
            if marker.is_none() {
                break;
            }
        } else {
            break;
        }
    }
    Ok(zones)
}

fn r53_parse_record_id(record_id: &str) -> Result<(&str, &str), TrpcError> {
    let (rtype, name) = record_id
        .split_once(':')
        .ok_or_else(|| TrpcError::bad_request("Invalid Route53 record id"))?;
    validate_record_type(rtype)?;
    validate_path_segment(name, "recordId")?;
    Ok((rtype, name))
}

fn r53_build_rrset_xml(record_type: &str, name: &str, content: &str, ttl: i32) -> String {
    let fqdn = r53_ensure_trailing_dot(name);
    let values_xml: String = content
        .lines()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            let formatted = if record_type == "TXT" && !v.starts_with('"') {
                serde_json::to_string(v).unwrap_or_else(|_| format!("\"{v}\""))
            } else {
                v.to_owned()
            };
            format!("<ResourceRecord><Value>{}</Value></ResourceRecord>", xml_escape(&formatted))
        })
        .collect();
    format!(
        "<ResourceRecordSet><Name>{}</Name><Type>{}</Type><TTL>{ttl}</TTL><ResourceRecords>{values_xml}</ResourceRecords></ResourceRecordSet>",
        xml_escape(&fqdn),
        xml_escape(record_type)
    )
}

// ---------------------------------------------------------------------------
// Unified dispatchers
// ---------------------------------------------------------------------------

async fn test_connection(config: &DnsProviderConfig) -> Result<(), TrpcError> {
    validate_config_endpoint(config).await?;
    let client = build_http_client(DNS_REQUEST_TIMEOUT)?;
    match config {
        DnsProviderConfig::Cloudflare(cfg) => {
            cf_fetch(&client, cfg, reqwest::Method::GET, "/zones?per_page=1", None).await?;
        }
        DnsProviderConfig::Porkbun(cfg) => {
            pb_fetch(&client, cfg, "/ping", Map::new()).await?;
        }
        DnsProviderConfig::Infomaniak(cfg) => {
            ik_request(
                &client,
                cfg,
                reqwest::Method::GET,
                "/1/products?service_name=domain&per_page=1",
                None,
            )
            .await?;
        }
        DnsProviderConfig::Ovh(cfg) => {
            if let Some(zone) = &cfg.zone {
                let enc = urlencoding::encode(zone);
                ovh_fetch(&client, cfg, reqwest::Method::GET, &format!("/domain/zone/{enc}"), None).await?;
            } else {
                ovh_fetch(&client, cfg, reqwest::Method::GET, "/domain/zone", None).await?;
            }
        }
        DnsProviderConfig::Route53(cfg) => {
            r53_fetch(&client, cfg, reqwest::Method::GET, "/2013-04-01/hostedzone", "maxitems=1", "").await?;
        }
    }
    Ok(())
}

async fn list_zones(config: &DnsProviderConfig) -> Result<Vec<DnsZone>, TrpcError> {
    validate_config_endpoint(config).await?;
    let client = build_http_client(DNS_REQUEST_TIMEOUT)?;
    match config {
        DnsProviderConfig::Cloudflare(cfg) => cf_list_zones(&client, cfg).await,
        DnsProviderConfig::Porkbun(cfg) => {
            let res = pb_fetch(&client, cfg, "/domain/listAll", Map::new()).await?;
            Ok(res
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|d| d.get("domain").and_then(Value::as_str))
                        .map(|d| DnsZone {
                            id: d.to_owned(),
                            name: d.to_owned(),
                        })
                        .collect()
                })
                .unwrap_or_default())
        }
        DnsProviderConfig::Infomaniak(cfg) => {
            let mut zones = Vec::new();
            let mut page = 1i64;
            loop {
                let res = ik_request(
                    &client,
                    cfg,
                    reqwest::Method::GET,
                    &format!("/1/products?service_name=domain&page={page}&per_page=100"),
                    None,
                )
                .await?;
                if let Some(arr) = res.get("data").and_then(Value::as_array) {
                    for d in arr {
                        if let Some(name) = d.get("customer_name").and_then(Value::as_str) {
                            zones.push(DnsZone {
                                id: name.to_owned(),
                                name: name.to_owned(),
                            });
                        }
                    }
                }
                let pages = res.get("pages").and_then(Value::as_i64).unwrap_or(1);
                if page >= pages {
                    break;
                }
                page += 1;
            }
            Ok(zones)
        }
        DnsProviderConfig::Ovh(cfg) => {
            if let Some(zone) = &cfg.zone {
                return Ok(vec![DnsZone {
                    id: zone.clone(),
                    name: zone.clone(),
                }]);
            }
            let res = ovh_fetch(&client, cfg, reqwest::Method::GET, "/domain/zone", None).await?;
            Ok(res
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|z| DnsZone {
                            id: z.to_owned(),
                            name: z.to_owned(),
                        })
                        .collect()
                })
                .unwrap_or_default())
        }
        DnsProviderConfig::Route53(cfg) => r53_list_zones(&client, cfg).await,
    }
}

async fn list_records(config: &DnsProviderConfig, zone_id: &str) -> Result<Vec<DnsRecord>, TrpcError> {
    validate_config_endpoint(config).await?;
    let client = build_http_client(DNS_REQUEST_TIMEOUT)?;
    match config {
        DnsProviderConfig::Cloudflare(cfg) => cf_list_records(&client, cfg, zone_id).await,
        DnsProviderConfig::Porkbun(cfg) => {
            let enc = urlencoding::encode(zone_id);
            let res = pb_fetch(&client, cfg, &format!("/dns/retrieve/{enc}"), Map::new()).await?;
            Ok(res
                .get("records")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|r| {
                            let rtype = r.get("type").and_then(Value::as_str).unwrap_or_default();
                            let content = r.get("content").and_then(Value::as_str).unwrap_or_default();
                            let prio = r.get("prio").and_then(Value::as_str);
                            let ttl = r
                                .get("ttl")
                                .and_then(|v| {
                                    v.as_i64()
                                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                                })
                                .unwrap_or(600);
                            DnsRecord {
                                id: r.get("id").and_then(Value::as_str).unwrap_or_default().to_owned(),
                                record_type: rtype.to_owned(),
                                name: r.get("name").and_then(Value::as_str).unwrap_or_default().to_owned(),
                                content: pb_inline_priority(rtype, content, prio),
                                ttl,
                                proxied: None,
                            }
                        })
                        .collect()
                })
                .unwrap_or_default())
        }
        DnsProviderConfig::Infomaniak(cfg) => {
            let enc = urlencoding::encode(zone_id);
            let res = ik_request(
                &client,
                cfg,
                reqwest::Method::GET,
                &format!("/2/zones/{enc}/records?with=records_description"),
                None,
            )
            .await?;
            Ok(res
                .get("data")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|r| {
                            let id = r
                                .get("id")
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    _ => v.to_string(),
                                })
                                .unwrap_or_default();
                            let source = r.get("source").and_then(Value::as_str).unwrap_or(".");
                            let target = r.get("target").and_then(Value::as_str).unwrap_or_default();
                            DnsRecord {
                                id,
                                record_type: r.get("type").and_then(Value::as_str).unwrap_or_default().to_owned(),
                                name: ik_to_fqdn(source, zone_id),
                                content: ik_unquote_target(target),
                                ttl: r.get("ttl").and_then(Value::as_i64).unwrap_or(300),
                                proxied: None,
                            }
                        })
                        .collect()
                })
                .unwrap_or_default())
        }
        DnsProviderConfig::Ovh(cfg) => {
            ovh_assert_zone(cfg, zone_id)?;
            let enc = urlencoding::encode(zone_id);
            let ids = ovh_fetch(
                &client,
                cfg,
                reqwest::Method::GET,
                &format!("/domain/zone/{enc}/record"),
                None,
            )
            .await?;
            let mut records = Vec::new();
            for id_val in ids.as_array().cloned().unwrap_or_default() {
                let Some(id) = id_val.as_i64() else { continue };
                let r = ovh_fetch(
                    &client,
                    cfg,
                    reqwest::Method::GET,
                    &format!("/domain/zone/{enc}/record/{id}"),
                    None,
                )
                .await?;
                let sub = r.get("subDomain").and_then(Value::as_str).unwrap_or("");
                records.push(DnsRecord {
                    id: id.to_string(),
                    record_type: r.get("fieldType").and_then(Value::as_str).unwrap_or_default().to_owned(),
                    name: ovh_to_fqdn(sub, zone_id),
                    content: r.get("target").and_then(Value::as_str).unwrap_or_default().to_owned(),
                    ttl: r.get("ttl").and_then(Value::as_i64).unwrap_or(0),
                    proxied: None,
                });
            }
            Ok(records)
        }
        DnsProviderConfig::Route53(cfg) => {
            let enc = urlencoding::encode(zone_id);
            let xml = r53_fetch(
                &client,
                cfg,
                reqwest::Method::GET,
                &format!("/2013-04-01/hostedzone/{enc}/rrset"),
                "",
                "",
            )
            .await?;
            let mut records = Vec::new();
            for block in extract_xml_blocks(&xml, "ResourceRecordSet") {
                let (Some(name), Some(rtype)) = (extract_xml_tag(block, "Name"), extract_xml_tag(block, "Type")) else {
                    continue;
                };
                let values: Vec<&str> = extract_xml_blocks(block, "ResourceRecord")
                    .into_iter()
                    .filter_map(|rr| extract_xml_tag(rr, "Value"))
                    .collect();
                if values.is_empty() {
                    continue;
                }
                let norm_name = name.trim_end_matches('.');
                let ttl = extract_xml_tag(block, "TTL")
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(300);
                records.push(DnsRecord {
                    id: format!("{rtype}:{norm_name}"),
                    record_type: rtype.to_owned(),
                    name: norm_name.to_owned(),
                    content: values.join("\n"),
                    ttl,
                    proxied: None,
                });
            }
            Ok(records)
        }
    }
}

async fn create_record(
    config: &DnsProviderConfig,
    record: &DnsRecordInput,
) -> Result<String, TrpcError> {
    validate_config_endpoint(config).await?;
    let client = build_http_client(DNS_REQUEST_TIMEOUT)?;
    match config {
        DnsProviderConfig::Cloudflare(cfg) => cf_upsert_record(&client, cfg, record).await,
        DnsProviderConfig::Porkbun(cfg) => {
            let enc_zone = urlencoding::encode(&record.zone_id);
            let subdomain = pb_to_subdomain(&record.name, &record.zone_id);
            let enc_sub = urlencoding::encode(&subdomain);
            let existing = pb_fetch(
                &client,
                cfg,
                &format!(
                    "/dns/retrieveByNameType/{enc_zone}/{}/{}",
                    urlencoding::encode(&record.record_type),
                    enc_sub
                ),
                Map::new(),
            )
            .await?;
            let (content, prio) = pb_split_value(&record.record_type, &record.content);
            let expected = pb_inline_priority(&record.record_type, &content, prio.as_deref());
            let mut body = Map::new();
            body.insert("name".into(), json!(subdomain));
            body.insert("type".into(), json!(record.record_type));
            body.insert("content".into(), json!(content));
            if let Some(p) = prio {
                body.insert("prio".into(), json!(p));
            }
            body.insert("ttl".into(), json!(record.ttl.unwrap_or(600)));

            let existing_id = existing.get("records").and_then(Value::as_array).and_then(|arr| {
                arr.iter().find_map(|r| {
                    let rt = r.get("type").and_then(Value::as_str).unwrap_or_default();
                    let rc = r.get("content").and_then(Value::as_str).unwrap_or_default();
                    let rp = r.get("prio").and_then(Value::as_str);
                    if pb_inline_priority(rt, rc, rp) == expected {
                        r.get("id").and_then(Value::as_str).map(ToOwned::to_owned)
                    } else {
                        None
                    }
                })
            });
            if let Some(id) = existing_id {
                let enc_id = urlencoding::encode(&id);
                pb_fetch(&client, cfg, &format!("/dns/edit/{enc_zone}/{enc_id}"), body).await?;
                return Ok(id);
            }
            let created = pb_fetch(&client, cfg, &format!("/dns/create/{enc_zone}"), body).await?;
            Ok(created
                .get("id")
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    _ => v.to_string(),
                })
                .ok_or_else(|| TrpcError::bad_request("Porkbun: missing record id"))?)
        }
        DnsProviderConfig::Infomaniak(cfg) => {
            let enc_zone = urlencoding::encode(&record.zone_id);
            let source = ik_to_source(&record.name, &record.zone_id);
            let body = json!({
                "type": record.record_type,
                "source": source,
                "target": ik_quote_target(&record.record_type, &record.content),
                "ttl": record.ttl.unwrap_or(300),
            });
            let created = ik_request(
                &client,
                cfg,
                reqwest::Method::POST,
                &format!("/2/zones/{enc_zone}/records"),
                Some(body),
            )
            .await?;
            let data = created.get("data").unwrap_or(&Value::Null);
            let id = match data {
                Value::Object(m) => m.get("id").map(|v| match v {
                    Value::String(s) => s.clone(),
                    _ => v.to_string(),
                }),
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
            id.ok_or_else(|| TrpcError::bad_request("Infomaniak: missing record id"))
        }
        DnsProviderConfig::Ovh(cfg) => {
            ovh_assert_zone(cfg, &record.zone_id)?;
            let enc_zone = urlencoding::encode(&record.zone_id);
            let sub = ovh_to_subdomain(&record.name, &record.zone_id);
            let mut body = Map::new();
            body.insert("fieldType".into(), json!(record.record_type));
            body.insert("subDomain".into(), json!(sub));
            body.insert("target".into(), json!(record.content));
            if let Some(ttl) = record.ttl {
                body.insert("ttl".into(), json!(ttl));
            }
            let created = ovh_fetch(
                &client,
                cfg,
                reqwest::Method::POST,
                &format!("/domain/zone/{enc_zone}/record"),
                Some(&Value::Object(body)),
            )
            .await?;
            ovh_refresh_zone(&client, cfg, &record.zone_id).await?;
            created
                .get("id")
                .map(|v| v.to_string())
                .ok_or_else(|| TrpcError::bad_request("OVH: missing record id"))
        }
        DnsProviderConfig::Route53(cfg) => {
            let zones = r53_list_zones(&client, cfg).await?;
            let zone_name = zones
                .iter()
                .find(|z| r53_strip_zone_prefix(&z.id) == r53_strip_zone_prefix(&record.zone_id))
                .map(|z| z.name.as_str())
                .ok_or_else(|| TrpcError::bad_request("Route53: hosted zone not found"))?;
            let qualified = r53_qualify_name(&record.name, zone_name);
            let rrset = r53_build_rrset_xml(
                &record.record_type,
                &qualified,
                &record.content,
                record.ttl.unwrap_or(300),
            );
            let xml_body = format!(
                "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>UPSERT</Action>{rrset}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
            );
            let enc_zone = urlencoding::encode(r53_strip_zone_prefix(&record.zone_id));
            r53_fetch(
                &client,
                cfg,
                reqwest::Method::POST,
                &format!("/2013-04-01/hostedzone/{enc_zone}/rrset"),
                "",
                &xml_body,
            )
            .await?;
            Ok(format!("{}:{qualified}", record.record_type))
        }
    }
}

async fn update_record(
    config: &DnsProviderConfig,
    zone_id: &str,
    record_id: &str,
    record: &DnsRecordInput,
) -> Result<String, TrpcError> {
    validate_config_endpoint(config).await?;
    let client = build_http_client(DNS_REQUEST_TIMEOUT)?;
    match config {
        DnsProviderConfig::Cloudflare(cfg) => {
            cf_update_record(&client, cfg, zone_id, record_id, record).await
        }
        DnsProviderConfig::Porkbun(cfg) => {
            let enc_zone = urlencoding::encode(zone_id);
            let enc_id = urlencoding::encode(record_id);
            let (content, prio) = pb_split_value(&record.record_type, &record.content);
            let mut body = Map::new();
            body.insert("name".into(), json!(pb_to_subdomain(&record.name, zone_id)));
            body.insert("type".into(), json!(record.record_type));
            body.insert("content".into(), json!(content));
            if let Some(p) = prio {
                body.insert("prio".into(), json!(p));
            }
            body.insert("ttl".into(), json!(record.ttl.unwrap_or(600)));
            pb_fetch(&client, cfg, &format!("/dns/edit/{enc_zone}/{enc_id}"), body).await?;
            Ok(record_id.to_owned())
        }
        DnsProviderConfig::Infomaniak(cfg) => {
            let enc_zone = urlencoding::encode(zone_id);
            let enc_id = urlencoding::encode(record_id);
            let body = json!({
                "type": record.record_type,
                "source": ik_to_source(&record.name, zone_id),
                "target": ik_quote_target(&record.record_type, &record.content),
                "ttl": record.ttl.unwrap_or(300),
            });
            ik_request(
                &client,
                cfg,
                reqwest::Method::PUT,
                &format!("/2/zones/{enc_zone}/records/{enc_id}"),
                Some(body),
            )
            .await?;
            Ok(record_id.to_owned())
        }
        DnsProviderConfig::Ovh(cfg) => {
            ovh_assert_zone(cfg, zone_id)?;
            let enc_zone = urlencoding::encode(zone_id);
            let enc_id = urlencoding::encode(record_id);
            let mut body = Map::new();
            body.insert("subDomain".into(), json!(ovh_to_subdomain(&record.name, zone_id)));
            body.insert("target".into(), json!(record.content));
            if let Some(ttl) = record.ttl {
                body.insert("ttl".into(), json!(ttl));
            }
            ovh_fetch(
                &client,
                cfg,
                reqwest::Method::PUT,
                &format!("/domain/zone/{enc_zone}/record/{enc_id}"),
                Some(&Value::Object(body)),
            )
            .await?;
            ovh_refresh_zone(&client, cfg, zone_id).await?;
            Ok(record_id.to_owned())
        }
        DnsProviderConfig::Route53(cfg) => {
            let (old_type, old_name) = r53_parse_record_id(record_id)?;
            let zones = r53_list_zones(&client, cfg).await?;
            let zone_name = zones
                .iter()
                .find(|z| r53_strip_zone_prefix(&z.id) == r53_strip_zone_prefix(zone_id))
                .map(|z| z.name.as_str())
                .ok_or_else(|| TrpcError::bad_request("Route53: hosted zone not found"))?;
            let qualified = r53_qualify_name(&record.name, zone_name);
            let new_rrset = r53_build_rrset_xml(
                &record.record_type,
                &qualified,
                &record.content,
                record.ttl.unwrap_or(300),
            );
            let mut changes = String::new();
            if old_type != record.record_type || !old_name.eq_ignore_ascii_case(&qualified) {
                let del_rrset = r53_build_rrset_xml(old_type, old_name, &record.content, record.ttl.unwrap_or(300));
                changes.push_str(&format!("<Change><Action>DELETE</Action>{del_rrset}</Change>"));
            }
            changes.push_str(&format!("<Change><Action>UPSERT</Action>{new_rrset}</Change>"));
            let xml_body = format!(
                "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes>{changes}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
            );
            let enc_zone = urlencoding::encode(r53_strip_zone_prefix(zone_id));
            r53_fetch(
                &client,
                cfg,
                reqwest::Method::POST,
                &format!("/2013-04-01/hostedzone/{enc_zone}/rrset"),
                "",
                &xml_body,
            )
            .await?;
            Ok(format!("{}:{qualified}", record.record_type))
        }
    }
}

async fn delete_record(
    config: &DnsProviderConfig,
    zone_id: &str,
    record_id: &str,
) -> Result<(), TrpcError> {
    validate_config_endpoint(config).await?;
    let client = build_http_client(DNS_REQUEST_TIMEOUT)?;
    match config {
        DnsProviderConfig::Cloudflare(cfg) => {
            cf_delete_record(&client, cfg, zone_id, record_id).await
        }
        DnsProviderConfig::Porkbun(cfg) => {
            let enc_zone = urlencoding::encode(zone_id);
            let enc_id = urlencoding::encode(record_id);
            pb_fetch(&client, cfg, &format!("/dns/delete/{enc_zone}/{enc_id}"), Map::new()).await?;
            Ok(())
        }
        DnsProviderConfig::Infomaniak(cfg) => {
            let enc_zone = urlencoding::encode(zone_id);
            let enc_id = urlencoding::encode(record_id);
            ik_request(
                &client,
                cfg,
                reqwest::Method::DELETE,
                &format!("/2/zones/{enc_zone}/records/{enc_id}"),
                None,
            )
            .await?;
            Ok(())
        }
        DnsProviderConfig::Ovh(cfg) => {
            ovh_assert_zone(cfg, zone_id)?;
            let enc_zone = urlencoding::encode(zone_id);
            let enc_id = urlencoding::encode(record_id);
            ovh_fetch(
                &client,
                cfg,
                reqwest::Method::DELETE,
                &format!("/domain/zone/{enc_zone}/record/{enc_id}"),
                None,
            )
            .await?;
            ovh_refresh_zone(&client, cfg, zone_id).await
        }
        DnsProviderConfig::Route53(cfg) => {
            let (rtype, name) = r53_parse_record_id(record_id)?;
            let records = list_records(config, zone_id).await?;
            let existing = records
                .iter()
                .find(|r| r.record_type == rtype && r.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| TrpcError::bad_request("Route53: record not found"))?;
            let rrset = r53_build_rrset_xml(&existing.record_type, &existing.name, &existing.content, existing.ttl as i32);
            let xml_body = format!(
                "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>DELETE</Action>{rrset}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
            );
            let enc_zone = urlencoding::encode(r53_strip_zone_prefix(zone_id));
            r53_fetch(
                &client,
                cfg,
                reqwest::Method::POST,
                &format!("/2013-04-01/hostedzone/{enc_zone}/rrset"),
                "",
                &xml_body,
            )
            .await?;
            Ok(())
        }
    }
}

fn validate_zone_and_record_ids(
    config: &DnsProviderConfig,
    zone_id: &str,
    record_id: Option<&str>,
) -> Result<(), TrpcError> {
    let clean_zone = match config {
        DnsProviderConfig::Route53(_) => r53_strip_zone_prefix(zone_id),
        _ => zone_id,
    };
    validate_path_segment(clean_zone, "zoneId")?;
    if let Some(rid) = record_id {
        match config {
            DnsProviderConfig::Route53(_) => {
                r53_parse_record_id(rid)?;
            }
            _ => {
                validate_path_segment(rid, "recordId")?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Router registration (11 procedures)
// ---------------------------------------------------------------------------

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // dnsProvider.all
    {
        let s = Arc::clone(&services);
        router.register_query("dnsProvider.all", move |_input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "read")?;
                let rows = sqlx::query(
                    r#"
                    SELECT "dnsProviderId", "name", "providerType"::text AS "providerType",
                           "config", "organizationId", "createdAt"
                    FROM "dns_provider"
                    WHERE "organizationId" = $1
                    ORDER BY "name" ASC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&s.pool)
                .await
                .map_err(map_db_err)?;

                let mut out = Vec::with_capacity(rows.len());
                for row in &rows {
                    out.push(provider_row_to_json(&s, row)?);
                }
                Ok(Value::Array(out))
            }
        });
    }

    // dnsProvider.one
    {
        let s = Arc::clone(&services);
        router.register_query("dnsProvider.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "read")?;
                let req: DnsProviderIdInput = parse_input(input)?;
                let (row, config) = find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;
                Ok(json!({
                    "dnsProviderId": row.get::<String, _>("dnsProviderId"),
                    "name": row.get::<String, _>("name"),
                    "providerType": row.get::<String, _>("providerType"),
                    "config": config.masked(),
                    "organizationId": row.get::<String, _>("organizationId"),
                    "createdAt": row.get::<String, _>("createdAt"),
                }))
            }
        });
    }

    // dnsProvider.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.create", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "create")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let mut req: CreateDnsProviderInput = parse_input(input)?;
                let name = validate_provider_name(&req.name)?.to_owned();
                req.config.trim_fields();
                req.config.validate()?;
                validate_config_endpoint(&req.config).await?;

                let encrypted_config = encrypt_config(&s, &req.config)?;
                let id = generate_id();
                let created_at = Utc::now().to_rfc3339();
                let ptype = req.config.provider_type();

                let row = sqlx::query(
                    r#"
                    INSERT INTO "dns_provider"
                        ("dnsProviderId", "name", "providerType", "config", "organizationId", "createdAt")
                    VALUES ($1, $2, $3::"DnsProviderType", $4, $5, $6)
                    RETURNING "dnsProviderId", "name", "providerType"::text AS "providerType",
                              "organizationId", "createdAt"
                    "#,
                )
                .bind(&id)
                .bind(&name)
                .bind(ptype)
                .bind(&encrypted_config)
                .bind(&org_id)
                .bind(&created_at)
                .fetch_one(&s.pool)
                .await
                .map_err(|e| map_dns_db_err(e, &name))?;

                Ok(json!({
                    "dnsProviderId": row.get::<String, _>("dnsProviderId"),
                    "name": row.get::<String, _>("name"),
                    "providerType": row.get::<String, _>("providerType"),
                    "config": req.config.masked(),
                    "organizationId": row.get::<String, _>("organizationId"),
                    "createdAt": row.get::<String, _>("createdAt"),
                }))
            }
        });
    }

    // dnsProvider.update
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.update", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: UpdateDnsProviderInput = parse_input(input)?;
                let (existing_row, existing_cfg) =
                    find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;

                let next_name = match req.name {
                    Some(n) => validate_provider_name(&n)?.to_owned(),
                    None => existing_row.get::<String, _>("name"),
                };
                let next_cfg = match req.config {
                    Some(Some(inc)) => {
                        let merged = merge_dns_config(inc, &existing_cfg)?;
                        merged.validate()?;
                        validate_config_endpoint(&merged).await?;
                        merged
                    }
                    Some(None) => {
                        return Err(TrpcError::bad_request("DNS provider config cannot be null"));
                    }
                    None => existing_cfg,
                };

                let encrypted_config = encrypt_config(&s, &next_cfg)?;
                let ptype = next_cfg.provider_type();

                let row = sqlx::query(
                    r#"
                    UPDATE "dns_provider"
                    SET "name" = $1, "providerType" = $2::"DnsProviderType", "config" = $3
                    WHERE "dnsProviderId" = $4 AND "organizationId" = $5
                    RETURNING "dnsProviderId", "name", "providerType"::text AS "providerType",
                              "organizationId", "createdAt"
                    "#,
                )
                .bind(&next_name)
                .bind(ptype)
                .bind(&encrypted_config)
                .bind(&req.dns_provider_id)
                .bind(&org_id)
                .fetch_optional(&s.pool)
                .await
                .map_err(|e| map_dns_db_err(e, &next_name))?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "DNS provider not found"))?;

                Ok(json!({
                    "dnsProviderId": row.get::<String, _>("dnsProviderId"),
                    "name": row.get::<String, _>("name"),
                    "providerType": row.get::<String, _>("providerType"),
                    "config": next_cfg.masked(),
                    "organizationId": row.get::<String, _>("organizationId"),
                    "createdAt": row.get::<String, _>("createdAt"),
                }))
            }
        });
    }

    // dnsProvider.remove
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.remove", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "delete")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: DnsProviderIdInput = parse_input(input)?;
                let res = sqlx::query(
                    r#"
                    DELETE FROM "dns_provider"
                    WHERE "dnsProviderId" = $1 AND "organizationId" = $2
                    "#,
                )
                .bind(&req.dns_provider_id)
                .bind(&org_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                if res.rows_affected() == 0 {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "DNS provider not found"));
                }
                Ok(Value::Bool(true))
            }
        });
    }

    // dnsProvider.testConnection
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.testConnection", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "create")?;

                let req: TestDnsProviderInput = parse_input(input)?;
                if req.config.is_none() && req.dns_provider_id.is_none() {
                    return Err(TrpcError::bad_request(
                        "Provide a config or a dnsProviderId to test",
                    ));
                }

                let mut cfg = if let Some(ref pid) = req.dns_provider_id {
                    let (_, existing_cfg) = find_provider_in_org(&s, pid, &org_id).await?;
                    match req.config {
                        Some(inc) => merge_dns_config(inc, &existing_cfg)?,
                        None => existing_cfg,
                    }
                } else {
                    req.config.unwrap()
                };
                cfg.trim_fields();
                cfg.validate()?;
                test_connection(&cfg).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // dnsProvider.listZones
    {
        let s = Arc::clone(&services);
        router.register_query("dnsProvider.listZones", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "read")?;
                let req: DnsProviderIdInput = parse_input(input)?;
                let (_, cfg) = find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;
                let zones = list_zones(&cfg).await?;
                serde_json::to_value(zones).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to serialize DNS zones",
                    )
                })
            }
        });
    }

    // dnsProvider.listRecords
    {
        let s = Arc::clone(&services);
        router.register_query("dnsProvider.listRecords", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "read")?;
                let req: ListDnsRecordsInput = parse_input(input)?;
                let (_, cfg) = find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;
                validate_zone_and_record_ids(&cfg, &req.zone_id, None)?;
                let records = list_records(&cfg, &req.zone_id).await?;
                serde_json::to_value(records).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to serialize DNS records",
                    )
                })
            }
        });
    }

    // dnsProvider.createRecord
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.createRecord", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: CreateDnsRecordInput = parse_input(input)?;
                validate_record_fields(&req.record_type, &req.name, &req.content, req.ttl)?;
                let (_, cfg) = find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;
                validate_zone_and_record_ids(&cfg, &req.zone_id, None)?;

                let id = create_record(
                    &cfg,
                    &DnsRecordInput {
                        zone_id: req.zone_id,
                        record_type: req.record_type,
                        name: req.name,
                        content: req.content,
                        ttl: req.ttl,
                        proxied: req.proxied,
                    },
                )
                .await?;
                Ok(json!({ "id": id }))
            }
        });
    }

    // dnsProvider.updateRecord
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.updateRecord", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "update")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: UpdateDnsRecordInput = parse_input(input)?;
                validate_record_fields(&req.record_type, &req.name, &req.content, req.ttl)?;
                let (_, cfg) = find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;
                validate_zone_and_record_ids(&cfg, &req.zone_id, Some(&req.record_id))?;

                let id = update_record(
                    &cfg,
                    &req.zone_id,
                    &req.record_id,
                    &DnsRecordInput {
                        zone_id: req.zone_id.clone(),
                        record_type: req.record_type,
                        name: req.name,
                        content: req.content,
                        ttl: req.ttl,
                        proxied: req.proxied,
                    },
                )
                .await?;
                Ok(json!({ "id": id }))
            }
        });
    }

    // dnsProvider.deleteRecord
    {
        let s = Arc::clone(&services);
        router.register_mutation("dnsProvider.deleteRecord", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "dnsProvider", "delete")?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: DeleteDnsRecordInput = parse_input(input)?;
                let (_, cfg) = find_provider_in_org(&s, &req.dns_provider_id, &org_id).await?;
                validate_zone_and_record_ids(&cfg, &req.zone_id, Some(&req.record_id))?;

                delete_record(&cfg, &req.zone_id, &req.record_id).await?;
                Ok(Value::Bool(true))
            }
        });
    }
}
