//! AI provider configuration and inference procedures (`ai.*`, 13 procedures).
//!
//! Security invariants:
//! - `apiKey` is encrypted at rest with `FieldCipher` (`enc:v1:`) on `create`,
//!   `update`, and `saveCustomProviders`.
//! - Plaintext and `enc:v1:` API keys are NEVER returned in any response; read
//!   endpoints omit `apiKey` (`getAll`, `getEnabledProviders`) or mask it as
//!   `"********"` alongside `hasApiKey: bool` (`one`, `create`, `update`,
//!   `getCustomProviders`, `saveCustomProviders`).
//! - User-supplied `apiUrl` / `baseUrl` values are validated via
//!   `git_http::validate_outbound_url(..., true)` on write AND before every
//!   outbound HTTP request (blocking metadata IPs/hostnames and non-canonical
//!   IPv4 while allowing LAN/loopback/Tailscale for self-hosted LLM servers).
//! - All outbound HTTP calls use `git_http::build_http_client` (redirects
//!   disabled, 30s timeout) with zero DB transactions held across I/O.
//! - `reqwest::Error` logs always use `err.without_url()`.
//! - Cross-org lookups and mutations return `NOT_FOUND`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, can_access_server};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, has_permission, is_api_key_request, map_db_err,
    parse_input, require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, decrypt_secret_opt, validate_outbound_url};

pub const AI_SECRET_MASK: &str = "********";
const AI_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn normalize_api_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_owned()
}

fn require_any_ai_permission(
    perms: &dogploy_auth::MemberPermissions,
    actions: &[&str],
) -> Result<(), TrpcError> {
    if actions.iter().any(|a| has_permission(perms, "ai", a)) {
        Ok(())
    } else {
        Err(TrpcError::new(TrpcErrorCode::Forbidden, "Permission denied"))
    }
}

fn get_provider_name(api_url: &str) -> &'static str {
    let lower = api_url.to_ascii_lowercase();
    if lower.contains("api.openai.com") {
        "openai"
    } else if lower.contains("azure.com") {
        "azure"
    } else if lower.contains("api.anthropic.com") {
        "anthropic"
    } else if lower.contains("api.cohere.ai") {
        "cohere"
    } else if lower.contains("api.perplexity.ai") {
        "perplexity"
    } else if lower.contains("api.mistral.ai") {
        "mistral"
    } else if lower.contains(":11434") || lower.contains("ollama") {
        "ollama"
    } else if lower.contains("api.deepinfra.com") {
        "deepinfra"
    } else if lower.contains("generativelanguage.googleapis.com") {
        "gemini"
    } else if lower.contains("openrouter.ai") {
        "openrouter"
    } else if lower.contains("api.z.ai") {
        "zai"
    } else if lower.contains("api.minimax.io") {
        "minimax"
    } else {
        "custom"
    }
}

fn build_provider_headers(api_url: &str, api_key: &str) -> Result<HeaderMap, TrpcError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    if api_key.is_empty() {
        return Ok(headers);
    }

    let lower = api_url.to_ascii_lowercase();
    if lower.contains("anthropic") {
        let key_val = HeaderValue::from_str(api_key)
            .map_err(|_| TrpcError::bad_request("Invalid API key header value"))?;
        headers.insert("x-api-key", key_val);
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
    } else if lower.contains("azure.com") {
        let key_val = HeaderValue::from_str(api_key)
            .map_err(|_| TrpcError::bad_request("Invalid API key header value"))?;
        headers.insert("api-key", key_val);
        let auth_val = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .map_err(|_| TrpcError::bad_request("Invalid API key header value"))?;
        headers.insert(AUTHORIZATION, auth_val);
    } else {
        let auth_val = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .map_err(|_| TrpcError::bad_request("Invalid API key header value"))?;
        headers.insert(AUTHORIZATION, auth_val);
    }

    Ok(headers)
}

fn encrypt_api_key(services: &AppServices, raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    services.cipher.encrypt(raw).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt API key",
        )
    })
}

fn decrypt_api_key(services: &AppServices, stored: &str) -> Result<String, TrpcError> {
    Ok(decrypt_secret_opt(&services.cipher, Some(stored))?.unwrap_or_default())
}

fn parse_org_metadata(raw: Option<&str>) -> serde_json::Map<String, Value> {
    raw.and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn mask_custom_provider(entry: &Value) -> Value {
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let api_url = entry
        .get("apiUrl")
        .or_else(|| entry.get("baseUrl"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let has_api_key = entry
        .get("apiKey")
        .and_then(Value::as_str)
        .is_some_and(|k| !k.is_empty());

    let mut out = json!({
        "name": name,
        "apiUrl": api_url,
        "hasApiKey": has_api_key,
    });
    if entry.get("baseUrl").is_some() {
        out["baseUrl"] = json!(api_url);
    }
    if has_api_key {
        out["apiKey"] = json!(AI_SECRET_MASK);
    }
    out
}

async fn load_custom_providers_raw(
    services: &AppServices,
    org_id: &str,
) -> Result<Vec<Value>, TrpcError> {
    let metadata_raw: Option<Option<String>> = sqlx::query_scalar(
        r#"SELECT "metadata" FROM "organization" WHERE "id" = $1 LIMIT 1"#,
    )
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let metadata = parse_org_metadata(metadata_raw.flatten().as_deref());
    Ok(metadata
        .get("aiProviders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

async fn enforce_custom_provider_allowlist(
    services: &AppServices,
    org_id: &str,
    api_url: &str,
) -> Result<(), TrpcError> {
    let custom = load_custom_providers_raw(services, org_id).await?;
    if custom.is_empty() {
        return Ok(());
    }
    let normalized = normalize_api_url(api_url);
    let allowed = custom.iter().any(|p| {
        p.get("apiUrl")
            .or_else(|| p.get("baseUrl"))
            .and_then(Value::as_str)
            .is_some_and(|u| normalize_api_url(u) == normalized)
    });
    if !allowed {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "This API URL is not in your organization's allowed AI providers",
        ));
    }
    Ok(())
}

async fn fetch_ai_row(
    services: &AppServices,
    ai_id: &str,
    org_id: &str,
) -> Result<sqlx::postgres::PgRow, TrpcError> {
    sqlx::query(
        r#"
        SELECT "aiId", "name", "apiUrl", "apiKey", "model", "isEnabled", "organizationId", "createdAt"
        FROM "ai"
        WHERE "aiId" = $1 AND "organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(ai_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "AI settings not found"))
}

fn row_to_masked_ai(row: &sqlx::postgres::PgRow) -> Value {
    let raw_key: String = row.get("apiKey");
    json!({
        "aiId": row.get::<String, _>("aiId"),
        "name": row.get::<String, _>("name"),
        "apiUrl": row.get::<String, _>("apiUrl"),
        "apiKey": AI_SECRET_MASK,
        "hasApiKey": !raw_key.is_empty(),
        "model": row.get::<String, _>("model"),
        "isEnabled": row.get::<bool, _>("isEnabled"),
        "organizationId": row.get::<String, _>("organizationId"),
        "createdAt": row.get::<String, _>("createdAt"),
    })
}

async fn resolve_input_api_key(
    services: &AppServices,
    perms: &dogploy_auth::MemberPermissions,
    org_id: &str,
    api_key: &str,
    api_url: &str,
    ai_id: Option<&str>,
) -> Result<String, TrpcError> {
    if api_key != AI_SECRET_MASK {
        return Ok(api_key.to_owned());
    }
    let Some(id) = ai_id.filter(|s| !s.is_empty()) else {
        return Ok(api_key.to_owned());
    };
    if !has_permission(perms, "ai", "update") {
        return Err(TrpcError::new(TrpcErrorCode::Forbidden, "Permission denied"));
    }
    let row = fetch_ai_row(services, id, org_id).await?;
    let stored_url: String = row.get("apiUrl");
    if normalize_api_url(&stored_url) != normalize_api_url(api_url) {
        return Err(TrpcError::bad_request(
            "API URL does not match the stored configuration",
        ));
    }
    let stored_key: String = row.get("apiKey");
    decrypt_api_key(services, &stored_key)
}

async fn call_chat_completion(
    api_url: &str,
    api_key: &str,
    model: &str,
    prompt: &str,
) -> Result<String, TrpcError> {
    let base = normalize_api_url(api_url);
    validate_outbound_url(&base, true).await?;

    let client = build_http_client(AI_HTTP_TIMEOUT)?;
    let headers = build_provider_headers(&base, api_key)?;
    let provider = get_provider_name(&base);

    let (endpoint, body) = if provider == "ollama" {
        (
            format!("{base}/api/chat"),
            json!({
                "model": model,
                "messages": [{ "role": "user", "content": prompt }],
                "stream": false,
            }),
        )
    } else if provider == "anthropic" {
        (
            format!("{base}/messages"),
            json!({
                "model": model,
                "max_tokens": 1024,
                "messages": [{ "role": "user", "content": prompt }],
            }),
        )
    } else {
        (
            format!("{base}/chat/completions"),
            json!({
                "model": model,
                "messages": [{ "role": "user", "content": prompt }],
            }),
        )
    };

    let parsed = Url::parse(&endpoint).map_err(|_| TrpcError::bad_request("Invalid AI API URL"))?;
    let resp = client
        .post(parsed)
        .headers(headers)
        .json(&body)
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(error = %err.without_url(), "AI chat completion request failed");
            TrpcError::bad_request("AI provider request failed")
        })?;

    let status = resp.status();
    let text = resp.text().await.map_err(|err| {
        tracing::warn!(error = %err.without_url(), "failed reading AI response body");
        TrpcError::bad_request("Failed to read AI provider response")
    })?;

    if !status.is_success() {
        return Err(TrpcError::bad_request(format!(
            "AI provider returned HTTP {}: {}",
            status.as_u16(),
            text.chars().take(500).collect::<String>()
        )));
    }

    let json: Value = serde_json::from_str(&text)
        .map_err(|_| TrpcError::bad_request("AI provider returned invalid JSON"))?;

    let content = json
        .pointer("/choices/0/message/content")
        .or_else(|| json.pointer("/message/content"))
        .or_else(|| json.pointer("/content/0/text"))
        .or_else(|| json.get("response"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    content.ok_or_else(|| TrpcError::bad_request("No response received from the model"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AiIdInput {
    ai_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateAiInput {
    name: String,
    api_url: String,
    api_key: String,
    model: String,
    #[serde(default = "default_true")]
    is_enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateAiInput {
    ai_id: String,
    name: Option<String>,
    api_url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    api_key: Option<Option<String>>,
    model: Option<String>,
    is_enabled: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomProviderInput {
    name: String,
    #[serde(default)]
    api_url: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveCustomProvidersInput {
    providers: Vec<CustomProviderInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetModelsInput {
    api_url: String,
    api_key: String,
    ai_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestConnectionInput {
    api_url: String,
    api_key: String,
    model: String,
    ai_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnalyzeLogsInput {
    ai_id: String,
    logs: String,
    context: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SuggestInput {
    ai_id: String,
    input: String,
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeploySuggestionInput {
    environment_id: String,
    id: String,
    docker_compose: String,
    #[allow(dead_code)]
    env_variables: String,
    server_id: Option<String>,
    name: String,
    #[allow(dead_code)]
    description: String,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. ai.one
    {
        let services = Arc::clone(&services);
        router.register_query("ai.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_any_ai_permission(&perms, &["read", "update"])?;
                let req: AiIdInput = parse_input(input)?;
                let row = fetch_ai_row(&services, &req.ai_id, &org_id).await?;
                Ok(row_to_masked_ai(&row))
            }
        });
    }

    // 2. ai.getAll
    {
        let services = Arc::clone(&services);
        router.register_query("ai.getAll", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_any_ai_permission(&perms, &["read", "create", "update", "delete"])?;
                let rows = sqlx::query(
                    r#"
                    SELECT "aiId", "name", "apiUrl", "apiKey", "model", "isEnabled", "organizationId", "createdAt"
                    FROM "ai"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&services.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .iter()
                    .map(|row| {
                        let raw_key: String = row.get("apiKey");
                        json!({
                            "aiId": row.get::<String, _>("aiId"),
                            "name": row.get::<String, _>("name"),
                            "apiUrl": row.get::<String, _>("apiUrl"),
                            "hasApiKey": !raw_key.is_empty(),
                            "model": row.get::<String, _>("model"),
                            "isEnabled": row.get::<bool, _>("isEnabled"),
                            "organizationId": row.get::<String, _>("organizationId"),
                            "createdAt": row.get::<String, _>("createdAt"),
                        })
                    })
                    .collect();
                Ok(Value::Array(out))
            }
        });
    }

    // 3. ai.getEnabledProviders
    {
        let services = Arc::clone(&services);
        router.register_query("ai.getEnabledProviders", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "read")?;
                let rows = sqlx::query(
                    r#"
                    SELECT "aiId", "name", "model"
                    FROM "ai"
                    WHERE "organizationId" = $1 AND "isEnabled" = true
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&services.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        json!({
                            "aiId": r.get::<String, _>("aiId"),
                            "name": r.get::<String, _>("name"),
                            "model": r.get::<String, _>("model"),
                        })
                    })
                    .collect();
                Ok(Value::Array(out))
            }
        });
    }

    // 4. ai.create
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.create", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "create")?;
                require_sensitive_verification(&services, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: CreateAiInput = parse_input(input)?;
                let name = req.name.trim();
                let model = req.model.trim();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("Name is required"));
                }
                if model.is_empty() {
                    return Err(TrpcError::bad_request("Model is required"));
                }
                let api_url = normalize_api_url(&req.api_url);
                validate_outbound_url(&api_url, true).await?;
                enforce_custom_provider_allowlist(&services, &org_id, &api_url).await?;

                let encrypted_key = encrypt_api_key(&services, &req.api_key)?;
                let ai_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                sqlx::query(
                    r#"
                    INSERT INTO "ai" ("aiId", "name", "apiUrl", "apiKey", "model", "isEnabled", "organizationId", "createdAt")
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    "#,
                )
                .bind(&ai_id)
                .bind(name)
                .bind(&api_url)
                .bind(&encrypted_key)
                .bind(model)
                .bind(req.is_enabled)
                .bind(&org_id)
                .bind(&created_at)
                .execute(&services.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!({
                    "aiId": ai_id,
                    "name": name,
                    "apiUrl": api_url,
                    "apiKey": AI_SECRET_MASK,
                    "hasApiKey": !req.api_key.is_empty(),
                    "model": model,
                    "isEnabled": req.is_enabled,
                    "organizationId": org_id,
                    "createdAt": created_at,
                }))
            }
        });
    }

    // 5. ai.update
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.update", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "update")?;
                require_sensitive_verification(&services, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: UpdateAiInput = parse_input(input)?;
                let existing = fetch_ai_row(&services, &req.ai_id, &org_id).await?;
                let existing_name: String = existing.get("name");
                let existing_url: String = existing.get("apiUrl");
                let existing_key: String = existing.get("apiKey");
                let existing_model: String = existing.get("model");
                let existing_enabled: bool = existing.get("isEnabled");

                let new_url = match req.api_url.as_deref() {
                    Some(u) => {
                        let normalized = normalize_api_url(u);
                        validate_outbound_url(&normalized, true).await?;
                        enforce_custom_provider_allowlist(&services, &org_id, &normalized).await?;
                        normalized
                    }
                    None => existing_url.clone(),
                };

                let url_changed = normalize_api_url(&new_url) != normalize_api_url(&existing_url);

                let new_key_stored = match req.api_key {
                    // Omitted: preserve existing
                    None => {
                        if url_changed && !existing_key.is_empty() {
                            return Err(TrpcError::bad_request(
                                "Changing the API URL requires entering the API key again",
                            ));
                        }
                        existing_key
                    }
                    // Explicit null: clear key
                    Some(None) => String::new(),
                    // Mask placeholder: preserve existing
                    Some(Some(ref k)) if k == AI_SECRET_MASK => {
                        if url_changed && !existing_key.is_empty() {
                            return Err(TrpcError::bad_request(
                                "Changing the API URL requires entering the API key again",
                            ));
                        }
                        existing_key
                    }
                    // Empty string: clear key
                    Some(Some(ref k)) if k.is_empty() => String::new(),
                    // New plaintext key: encrypt
                    Some(Some(ref k)) => encrypt_api_key(&services, k)?,
                };

                let new_name = match req.name.as_deref() {
                    Some(n) => {
                        let trimmed = n.trim();
                        if trimmed.is_empty() {
                            return Err(TrpcError::bad_request("Name is required"));
                        }
                        trimmed.to_owned()
                    }
                    None => existing_name,
                };
                let new_model = match req.model.as_deref() {
                    Some(m) => {
                        let trimmed = m.trim();
                        if trimmed.is_empty() {
                            return Err(TrpcError::bad_request("Model is required"));
                        }
                        trimmed.to_owned()
                    }
                    None => existing_model,
                };
                let new_enabled = req.is_enabled.unwrap_or(existing_enabled);

                let updated = sqlx::query(
                    r#"
                    UPDATE "ai"
                    SET "name" = $1, "apiUrl" = $2, "apiKey" = $3, "model" = $4, "isEnabled" = $5
                    WHERE "aiId" = $6 AND "organizationId" = $7
                    RETURNING "aiId", "name", "apiUrl", "apiKey", "model", "isEnabled", "organizationId", "createdAt"
                    "#,
                )
                .bind(&new_name)
                .bind(&new_url)
                .bind(&new_key_stored)
                .bind(&new_model)
                .bind(new_enabled)
                .bind(&req.ai_id)
                .bind(&org_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "AI settings not found"))?;

                Ok(row_to_masked_ai(&updated))
            }
        });
    }

    // 6. ai.delete
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.delete", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "delete")?;
                require_sensitive_verification(&services, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: AiIdInput = parse_input(input)?;
                let deleted: Option<String> = sqlx::query_scalar(
                    r#"DELETE FROM "ai" WHERE "aiId" = $1 AND "organizationId" = $2 RETURNING "aiId""#,
                )
                .bind(&req.ai_id)
                .bind(&org_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                if deleted.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "AI settings not found",
                    ));
                }
                Ok(Value::Bool(true))
            }
        });
    }

    // 7. ai.getCustomProviders
    {
        let services = Arc::clone(&services);
        router.register_query("ai.getCustomProviders", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_any_ai_permission(&perms, &["read", "create", "update"])?;
                let raw = load_custom_providers_raw(&services, &org_id).await?;
                let masked: Vec<Value> = raw.iter().map(mask_custom_provider).collect();
                Ok(Value::Array(masked))
            }
        });
    }

    // 8. ai.saveCustomProviders
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.saveCustomProviders", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                if perms.role != "owner" && perms.role != "admin" {
                    return Err(TrpcError::new(TrpcErrorCode::Forbidden, "Permission denied"));
                }
                require_sensitive_verification(&services, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: SaveCustomProvidersInput = parse_input(input)?;

                let metadata_raw: Option<Option<String>> = sqlx::query_scalar(
                    r#"SELECT "metadata" FROM "organization" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&org_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                let Some(meta_opt) = metadata_raw else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Organization not found",
                    ));
                };

                let mut metadata = parse_org_metadata(meta_opt.as_deref());
                let existing_providers = metadata
                    .get("aiProviders")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                let mut stored_providers = Vec::with_capacity(req.providers.len());
                let mut response_providers = Vec::with_capacity(req.providers.len());

                for p in req.providers {
                    let name = p.name.trim();
                    if name.is_empty() {
                        return Err(TrpcError::bad_request("Name is required"));
                    }
                    let raw_url = p
                        .api_url
                        .as_deref()
                        .or(p.base_url.as_deref())
                        .unwrap_or_default();
                    let url = normalize_api_url(raw_url);
                    validate_outbound_url(&url, true).await?;

                    let stored_key = match p.api_key.as_deref() {
                        None | Some("") => None,
                        Some(AI_SECRET_MASK) => existing_providers.iter().find_map(|ep| {
                            let ep_name = ep.get("name").and_then(Value::as_str)?;
                            let ep_url = ep
                                .get("apiUrl")
                                .or_else(|| ep.get("baseUrl"))
                                .and_then(Value::as_str)?;
                            if ep_name == name && normalize_api_url(ep_url) == url {
                                ep.get("apiKey").and_then(Value::as_str).map(str::to_owned)
                            } else {
                                None
                            }
                        }),
                        Some(k) => Some(encrypt_api_key(&services, k)?),
                    };

                    let mut entry = json!({
                        "name": name,
                        "apiUrl": url,
                    });
                    if let Some(ref k) = stored_key {
                        entry["apiKey"] = json!(k);
                    }
                    response_providers.push(mask_custom_provider(&entry));
                    stored_providers.push(entry);
                }

                metadata.insert("aiProviders".to_owned(), Value::Array(stored_providers));
                let updated_meta = serde_json::to_string(&metadata).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to serialize organization metadata",
                    )
                })?;

                sqlx::query(r#"UPDATE "organization" SET "metadata" = $1 WHERE "id" = $2"#)
                    .bind(&updated_meta)
                    .bind(&org_id)
                    .execute(&services.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Array(response_providers))
            }
        });
    }

    // 9. ai.getModels
    {
        let services = Arc::clone(&services);
        router.register_query("ai.getModels", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_any_ai_permission(&perms, &["read", "create", "update"])?;
                let req: GetModelsInput = parse_input(input)?;
                let api_url = normalize_api_url(&req.api_url);
                if api_url.is_empty() {
                    return Err(TrpcError::bad_request("API URL is required"));
                }

                let api_key = resolve_input_api_key(
                    &services,
                    &perms,
                    &org_id,
                    &req.api_key,
                    &api_url,
                    req.ai_id.as_deref(),
                )
                .await?;

                validate_outbound_url(&api_url, true).await?;

                let provider = get_provider_name(&api_url);
                let now = now_millis();
                match provider {
                    "perplexity" => {
                        return Ok(json!([
                            { "id": "sonar-deep-research", "object": "model", "created": now, "owned_by": "perplexity" },
                            { "id": "sonar-reasoning-pro", "object": "model", "created": now, "owned_by": "perplexity" },
                            { "id": "sonar-reasoning", "object": "model", "created": now, "owned_by": "perplexity" },
                            { "id": "sonar-pro", "object": "model", "created": now, "owned_by": "perplexity" },
                            { "id": "sonar", "object": "model", "created": now, "owned_by": "perplexity" },
                        ]));
                    }
                    "zai" => {
                        return Ok(json!([
                            { "id": "glm-5", "object": "model", "created": now, "owned_by": "zai" },
                            { "id": "glm-4.7", "object": "model", "created": now, "owned_by": "zai" },
                        ]));
                    }
                    "minimax" => {
                        return Ok(json!([
                            { "id": "MiniMax-M2.7", "object": "model", "created": now, "owned_by": "minimax" },
                        ]));
                    }
                    _ => {}
                }

                let client = build_http_client(AI_HTTP_TIMEOUT)?;
                let (endpoint, headers) = match provider {
                    "ollama" => (
                        format!("{api_url}/api/tags"),
                        build_provider_headers(&api_url, &api_key)?,
                    ),
                    "gemini" => {
                        let mut u = Url::parse(&format!("{api_url}/models"))
                            .map_err(|_| TrpcError::bad_request("Invalid API URL"))?;
                        u.query_pairs_mut().append_pair("key", &api_key);
                        (u.to_string(), HeaderMap::new())
                    }
                    _ => {
                        if api_key.is_empty() {
                            return Err(TrpcError::bad_request(
                                "API key must contain at least 1 character(s)",
                            ));
                        }
                        (
                            format!("{api_url}/models"),
                            build_provider_headers(&api_url, &api_key)?,
                        )
                    }
                };

                let parsed = Url::parse(&endpoint)
                    .map_err(|_| TrpcError::bad_request("Invalid AI API URL"))?;
                let resp = client
                    .get(parsed)
                    .headers(headers)
                    .send()
                    .await
                    .map_err(|err| {
                        tracing::warn!(error = %err.without_url(), "AI getModels request failed");
                        TrpcError::bad_request("Failed to fetch models from AI provider")
                    })?;

                let status = resp.status();
                let body_text = resp.text().await.map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "failed reading getModels body");
                    TrpcError::bad_request("Failed to read models response")
                })?;

                if !status.is_success() {
                    return Err(TrpcError::bad_request(format!(
                        "Failed to fetch models: {}",
                        body_text.chars().take(500).collect::<String>()
                    )));
                }

                let res: Value = serde_json::from_str(&body_text)
                    .map_err(|_| TrpcError::bad_request("Invalid JSON from AI provider"))?;

                let map_models = |items: &[Value]| -> Vec<Value> {
                    items
                        .iter()
                        .map(|m| {
                            let id = m
                                .get("id")
                                .or_else(|| m.get("name"))
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            json!({
                                "id": id,
                                "object": "model",
                                "created": now,
                                "owned_by": m.get("owned_by").and_then(Value::as_str).unwrap_or("provider"),
                            })
                        })
                        .collect()
                };

                if let Some(arr) = res.as_array() {
                    return Ok(Value::Array(map_models(arr)));
                }
                if let Some(arr) = res.get("models").and_then(Value::as_array) {
                    return Ok(Value::Array(map_models(arr)));
                }
                if let Some(arr) = res.get("data").and_then(Value::as_array) {
                    return Ok(Value::Array(arr.clone()));
                }
                if let Some(obj) = res.as_object() {
                    if let Some(arr) = obj.values().find_map(Value::as_array) {
                        return Ok(Value::Array(map_models(arr)));
                    }
                }
                Ok(Value::Array(Vec::new()))
            }
        });
    }

    // 10. ai.testConnection
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.testConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_any_ai_permission(&perms, &["create", "update"])?;
                let req: TestConnectionInput = parse_input(input)?;
                let api_url = normalize_api_url(&req.api_url);
                if api_url.is_empty() || req.model.trim().is_empty() {
                    return Err(TrpcError::bad_request("API URL and model are required"));
                }

                let api_key = resolve_input_api_key(
                    &services,
                    &perms,
                    &org_id,
                    &req.api_key,
                    &api_url,
                    req.ai_id.as_deref(),
                )
                .await?;

                call_chat_completion(&api_url, &api_key, req.model.trim(), "Reply with 'ok'")
                    .await?;

                Ok(json!({
                    "success": true,
                    "message": "Connection successful",
                }))
            }
        });
    }

    // 11. ai.analyzeLogs
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.analyzeLogs", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "read")?;
                let req: AnalyzeLogsInput = parse_input(input)?;
                if req.logs.trim().is_empty() {
                    return Err(TrpcError::bad_request("Logs are required"));
                }
                let context_label = match req.context.as_str() {
                    "build" => "build/deployment",
                    "runtime" => "runtime/container",
                    _ => return Err(TrpcError::bad_request("Invalid context")),
                };

                let row = fetch_ai_row(&services, &req.ai_id, &org_id).await?;
                let is_enabled: bool = row.get("isEnabled");
                if !is_enabled {
                    return Err(TrpcError::bad_request("AI provider is not enabled"));
                }
                let api_url: String = row.get("apiUrl");
                let stored_key: String = row.get("apiKey");
                let model: String = row.get("model");
                let api_key = decrypt_api_key(&services, &stored_key)?;

                let prompt = format!(
                    "You are a DevOps engineer analyzing {context_label} logs. Analyze the following logs and provide:\n\n\
                     1. **Summary**: A brief summary of what's happening\n\
                     2. **Issues Found**: Any errors, warnings, or problems detected\n\
                     3. **Root Cause**: The most likely root cause if there are errors\n\
                     4. **Suggested Fix**: Actionable steps to resolve the issues\n\n\
                     Be concise and practical. Focus on the most important issues. If the logs look healthy, say so briefly.\n\n\
                     Logs:\n{}",
                    req.logs
                );

                let analysis = call_chat_completion(&api_url, &api_key, &model, &prompt).await?;
                Ok(json!({ "analysis": analysis }))
            }
        });
    }

    // 12. ai.suggest
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.suggest", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "read")?;
                let req: SuggestInput = parse_input(input)?;

                let row = fetch_ai_row(&services, &req.ai_id, &org_id).await?;
                let is_enabled: bool = row.get("isEnabled");
                if !is_enabled {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "AI features are not enabled for this configuration",
                    ));
                }

                if let Some(ref server_id) = req.server_id {
                    let server_org: Option<String> = sqlx::query_scalar(
                        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
                    )
                    .bind(server_id)
                    .fetch_optional(&services.pool)
                    .await
                    .map_err(map_db_err)?;
                    if server_org.as_deref() != Some(org_id.as_str()) {
                        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
                    }
                }

                let api_url: String = row.get("apiUrl");
                let stored_key: String = row.get("apiKey");
                let model: String = row.get("model");
                let api_key = decrypt_api_key(&services, &stored_key)?;

                let prompt = format!(
                    "Return a JSON array of up to 3 Docker Compose deployment suggestions for the following request. \
                     Each item must have keys: id, name, shortDescription, description, dockerCompose, envVariables, domains.\n\n\
                     Request: {}",
                    req.input
                );

                let text = call_chat_completion(&api_url, &api_key, &model, &prompt).await?;
                let parsed: Value = serde_json::from_str(&text)
                    .map_err(|_| TrpcError::bad_request("AI provider did not return valid JSON suggestions"))?;
                Ok(parsed)
            }
        });
    }

    // 13. ai.deploy
    {
        let services = Arc::clone(&services);
        router.register_mutation("ai.deploy", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "ai", "read")?;
                let req: DeploySuggestionInput = parse_input(input)?;
                if req.name.trim().is_empty()
                    || req.id.trim().is_empty()
                    || req.docker_compose.trim().is_empty()
                {
                    return Err(TrpcError::bad_request(
                        "name, id, and dockerCompose are required",
                    ));
                }

                if let Some(ref server_id) = req.server_id {
                    let server_org: Option<String> = sqlx::query_scalar(
                        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
                    )
                    .bind(server_id)
                    .fetch_optional(&services.pool)
                    .await
                    .map_err(map_db_err)?;
                    if server_org.as_deref() != Some(org_id.as_str()) {
                        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
                    }
                    if !can_access_server(&perms, server_id) {
                        return Err(TrpcError::new(TrpcErrorCode::Forbidden, "Forbidden"));
                    }
                }

                let env_row = sqlx::query(
                    r#"
                    SELECT e."environmentId", e."projectId", p."organizationId"
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE e."environmentId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&req.environment_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                let Some(env_row) = env_row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Environment not found",
                    ));
                };
                let env_org: String = env_row.get("organizationId");
                let project_id: String = env_row.get("projectId");
                if env_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Environment not found",
                    ));
                }
                if !can_access_project(&perms, &project_id)
                    || !can_access_environment(&perms, &req.environment_id)
                {
                    return Err(TrpcError::new(TrpcErrorCode::Forbidden, "Forbidden"));
                }

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "AI compose suggestion deployment is not yet implemented in dogploy",
                ))
            }
        });
    }
}
