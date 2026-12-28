//! Port of upstream `admin` tRPC router (2/2 procedures).
//!
//! Security invariants:
//! - Both `getAgentSettings` and `setupMonitoring` require `owner` or `admin`
//!   role in the active organization (`FORBIDDEN` otherwise).
//! - `setupMonitoring` enforces `require_sensitive_verification`.
//! - The raw `agentConfig.token` secret is NEVER returned in any response;
//!   callers only see `hasToken: bool`.

use std::sync::Arc;

use dogploy_auth::is_admin_or_owner;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    generate_random_secret, is_api_key_request, map_db_err, parse_input, require_org_ctx,
    require_sensitive_verification, AppServices,
};

const DEFAULT_AGENT_INTERVAL_SECS: i64 = 60;
const DEFAULT_AGENT_RETENTION_DAYS: i64 = 30;
const MAX_AGENT_TOKEN_LEN: usize = 512;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentThresholdsInput {
    #[serde(default)]
    cpu: Option<f64>,
    #[serde(default)]
    memory: Option<f64>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentConfigInput {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    interval: Option<i64>,
    #[serde(default)]
    retention_days: Option<i64>,
    #[serde(default)]
    thresholds: Option<AgentThresholdsInput>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SetupMonitoringInput {
    #[serde(default)]
    agent_config: Option<AgentConfigInput>,
}

fn validate_agent_token(token: &str) -> Result<(), TrpcError> {
    if token.is_empty() {
        return Err(TrpcError::bad_request("agentConfig.token must not be empty"));
    }
    if token.len() > MAX_AGENT_TOKEN_LEN {
        return Err(TrpcError::bad_request(
            "agentConfig.token exceeds maximum length of 512 bytes",
        ));
    }
    if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TrpcError::bad_request(
            "agentConfig.token must not contain control characters",
        ));
    }
    Ok(())
}

fn redact_agent_config(config: &Value) -> Value {
    let has_token = config
        .get("token")
        .and_then(Value::as_str)
        .is_some_and(|t| !t.is_empty());
    let interval = config
        .get("interval")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_AGENT_INTERVAL_SECS);
    let retention_days = config
        .get("retentionDays")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_AGENT_RETENTION_DAYS);
    let cpu = config
        .get("thresholds")
        .and_then(|t| t.get("cpu"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let memory = config
        .get("thresholds")
        .and_then(|t| t.get("memory"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);

    json!({
        "hasToken": has_token,
        "interval": interval,
        "retentionDays": retention_days,
        "thresholds": {
            "cpu": cpu,
            "memory": memory,
        },
    })
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. admin.getAgentSettings (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("admin.getAgentSettings", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if !is_admin_or_owner(&perms) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You must be an admin or owner to view agent settings",
                    ));
                }

                let row = sqlx::query(
                    r#"
                    SELECT "agentConfig"
                    FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    "#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Agent config not found",
                    ));
                };

                let agent_config: Value = row.get("agentConfig");
                Ok(redact_agent_config(&agent_config))
            }
        });
    }

    // 2. admin.setupMonitoring (admin mutation + sensitive verification)
    {
        let svc = Arc::clone(&services);
        router.register_mutation("admin.setupMonitoring", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if !is_admin_or_owner(&perms) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You must be an admin or owner to configure monitoring",
                    ));
                }
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx)).await?;

                let parsed: SetupMonitoringInput = if input.is_null() {
                    SetupMonitoringInput::default()
                } else {
                    parse_input(input)?
                };

                if let Some(cfg) = parsed.agent_config.as_ref() {
                    if let Some(token) = cfg.token.as_deref() {
                        validate_agent_token(token)?;
                    }
                    if let Some(interval) = cfg.interval {
                        if interval < 10 {
                            return Err(TrpcError::bad_request(
                                "agentConfig.interval must be at least 10 seconds",
                            ));
                        }
                    }
                    if let Some(retention_days) = cfg.retention_days {
                        if retention_days < 1 {
                            return Err(TrpcError::bad_request(
                                "agentConfig.retentionDays must be at least 1",
                            ));
                        }
                    }
                    if let Some(thresholds) = cfg.thresholds.as_ref() {
                        if let Some(cpu) = thresholds.cpu {
                            if !cpu.is_finite() || !(0.0..=100.0).contains(&cpu) {
                                return Err(TrpcError::bad_request(
                                    "agentConfig.thresholds.cpu must be between 0 and 100",
                                ));
                            }
                        }
                        if let Some(memory) = thresholds.memory {
                            if !memory.is_finite() || !(0.0..=100.0).contains(&memory) {
                                return Err(TrpcError::bad_request(
                                    "agentConfig.thresholds.memory must be between 0 and 100",
                                ));
                            }
                        }
                    }
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let row = sqlx::query(
                    r#"
                    SELECT "id", "agentConfig"
                    FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    FOR UPDATE
                    "#,
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Web server settings not found",
                    ));
                };

                let settings_id: String = row.get("id");
                let existing: Value = row.get("agentConfig");

                let existing_token = existing
                    .get("token")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned);
                let existing_interval = existing
                    .get("interval")
                    .and_then(Value::as_i64)
                    .unwrap_or(DEFAULT_AGENT_INTERVAL_SECS);
                let existing_retention = existing
                    .get("retentionDays")
                    .and_then(Value::as_i64)
                    .unwrap_or(DEFAULT_AGENT_RETENTION_DAYS);
                let existing_cpu = existing
                    .get("thresholds")
                    .and_then(|t| t.get("cpu"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let existing_mem = existing
                    .get("thresholds")
                    .and_then(|t| t.get("memory"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);

                let incoming = parsed.agent_config;
                let raw_token = incoming
                    .as_ref()
                    .and_then(|c| c.token.clone())
                    .or(existing_token)
                    .unwrap_or_else(|| generate_random_secret(32));
                let stored_token = if raw_token.starts_with("enc:v1:") {
                    raw_token
                } else {
                    svc.cipher.encrypt(&raw_token).map_err(|e| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to encrypt agent token: {e}"),
                        )
                    })?
                };
                let interval = incoming
                    .as_ref()
                    .and_then(|c| c.interval)
                    .unwrap_or(existing_interval);
                let retention_days = incoming
                    .as_ref()
                    .and_then(|c| c.retention_days)
                    .unwrap_or(existing_retention);
                let cpu = incoming
                    .as_ref()
                    .and_then(|c| c.thresholds.as_ref())
                    .and_then(|t| t.cpu)
                    .unwrap_or(existing_cpu);
                let memory = incoming
                    .as_ref()
                    .and_then(|c| c.thresholds.as_ref())
                    .and_then(|t| t.memory)
                    .unwrap_or(existing_mem);

                let next_config = json!({
                    "token": stored_token,
                    "interval": interval,
                    "retentionDays": retention_days,
                    "thresholds": {
                        "cpu": cpu,
                        "memory": memory,
                    },
                });

                sqlx::query(
                    r#"UPDATE "webServerSettings" SET "agentConfig" = $1, "updated_at" = NOW() WHERE "id" = $2"#,
                )
                .bind(&next_config)
                .bind(&settings_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                let mut result = redact_agent_config(&next_config);
                if let Some(obj) = result.as_object_mut() {
                    obj.insert("updated".to_owned(), json!(true));
                    obj.insert("agentDeployed".to_owned(), json!(false));
                    obj.insert(
                        "message".to_owned(),
                        json!("Agent configuration saved. Automatic monitoring agent container deployment is not yet implemented in this runtime."),
                    );
                }
                Ok(result)
            }
        });
    }
}
