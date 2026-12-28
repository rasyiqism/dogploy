//! Port of upstream `notification` tRPC router — extra providers (33 procedures).
//!
//! Brings `notification` parity from 7/40 to 40/40.
//!
//! Batch A (18 procedures):
//! - Slack (3): `createSlack`, `updateSlack`, `testSlackConnection`
//! - Discord (3): `createDiscord`, `updateDiscord`, `testDiscordConnection`
//! - Telegram (3): `createTelegram`, `updateTelegram`, `testTelegramConnection`
//! - Gotify (3): `createGotify`, `updateGotify`, `testGotifyConnection`
//! - Ntfy (3): `createNtfy`, `updateNtfy`, `testNtfyConnection`
//! - Pushover (3): `createPushover`, `updatePushover`, `testPushoverConnection`
//!
//! Batch B (15 procedures):
//! - Mattermost (3): `createMattermost`, `updateMattermost`, `testMattermostConnection`
//! - Teams (3): `createTeams`, `updateTeams`, `testTeamsConnection`
//! - Lark (3): `createLark`, `updateLark`, `testLarkConnection`
//! - Resend (3): `createResend`, `updateResend`, `testResendConnection`
//! - Custom (3): `createCustom`, `updateCustom`, `testCustomConnection`
//!
//! Security invariants:
//! - Secrets (`slack.webhookUrl`, `discord.webhookUrl`, `telegram.botToken`,
//!   `gotify.appToken`, `ntfy.accessToken`, `pushover.userKey`, `pushover.apiToken`,
//!   `mattermost.webhookUrl`, `teams.webhookUrl`, `lark.webhookUrl`, `resend.apiKey`,
//!   `custom.endpoint`, `custom.headers`)
//!   are encrypted with `FieldCipher` (`enc:v1:`) on write and are NEVER returned
//!   in any API response (neither plaintext nor ciphertext).
//! - Outbound URLs (`webhookUrl`, `gotify.serverUrl`, `ntfy.serverUrl`, `custom.endpoint`)
//!   are validated via [`crate::api::git_http::validate_outbound_url`] with `allow_http = true`
//!   (blocks cloud metadata and non-canonical IPv4 while allowing self-hosted LAN/loopback).
//! - Outbound HTTP uses [`crate::api::git_http::build_http_client`] (no redirects, 15s timeout).
//! - Always logs `err.without_url()` on `reqwest::Error` so secrets/URLs are never logged.
//! - Custom headers reject CR/LF/NUL and disallow overriding `Host` / `Content-Length`.
//! - Resend email addresses reject CR/LF/NUL and are parsed with `lettre::message::Mailbox`.
//! - No DB transaction is held across outbound HTTP calls.
//! - All 33 procedures enforce `notification` RBAC; `create*` and `update*` enforce
//!   `require_sensitive_verification`.
//! - Cross-org lookups/mutations return `NOT_FOUND`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_crypto::FieldCipher;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::{HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, naive_to_iso,
    parse_input, require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, validate_outbound_url};
use crate::api::notifications_email::{
    reject_header_control_chars, validate_addresses, validate_non_empty_field, validate_project_ids,
};

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateFlags {
    name: String,
    #[serde(default)]
    app_deploy: bool,
    #[serde(default)]
    app_build_error: bool,
    #[serde(default)]
    database_backup: bool,
    #[serde(default)]
    dokploy_backup: bool,
    #[serde(default)]
    volume_backup: bool,
    #[serde(default)]
    dokploy_restart: bool,
    #[serde(default)]
    docker_cleanup: bool,
    #[serde(default)]
    server_threshold: bool,
    #[serde(default)]
    project_ids: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateFlags {
    name: Option<String>,
    app_deploy: Option<bool>,
    app_build_error: Option<bool>,
    database_backup: Option<bool>,
    dokploy_backup: Option<bool>,
    volume_backup: Option<bool>,
    dokploy_restart: Option<bool>,
    docker_cleanup: Option<bool>,
    server_threshold: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    project_ids: Option<Option<Vec<String>>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateSlackInput {
    #[serde(flatten)]
    flags: CreateFlags,
    webhook_url: String,
    #[serde(default)]
    channel: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSlackInput {
    notification_id: String,
    slack_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    webhook_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    channel: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestSlackInput {
    webhook_url: String,
    #[serde(default)]
    channel: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDiscordInput {
    #[serde(flatten)]
    flags: CreateFlags,
    webhook_url: String,
    #[serde(default)]
    decoration: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDiscordInput {
    notification_id: String,
    discord_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    webhook_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    decoration: Option<Option<bool>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestDiscordInput {
    webhook_url: String,
    #[serde(default)]
    decoration: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTelegramInput {
    #[serde(flatten)]
    flags: CreateFlags,
    bot_token: String,
    chat_id: String,
    #[serde(default)]
    message_thread_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateTelegramInput {
    notification_id: String,
    telegram_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    bot_token: Option<Option<String>>,
    chat_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    message_thread_id: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestTelegramInput {
    bot_token: String,
    chat_id: String,
    #[serde(default)]
    message_thread_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGotifyInput {
    #[serde(flatten)]
    flags: CreateFlags,
    server_url: String,
    app_token: String,
    #[serde(default = "default_gotify_priority")]
    priority: i32,
    #[serde(default)]
    decoration: Option<bool>,
}

fn default_gotify_priority() -> i32 {
    5
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGotifyInput {
    notification_id: String,
    gotify_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    server_url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    app_token: Option<Option<String>>,
    priority: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    decoration: Option<Option<bool>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestGotifyInput {
    server_url: String,
    app_token: String,
    #[serde(default = "default_gotify_priority")]
    priority: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateNtfyInput {
    #[serde(flatten)]
    flags: CreateFlags,
    server_url: String,
    topic: String,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default = "default_ntfy_priority")]
    priority: i32,
}

fn default_ntfy_priority() -> i32 {
    3
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateNtfyInput {
    notification_id: String,
    ntfy_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    server_url: Option<String>,
    topic: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    access_token: Option<Option<String>>,
    priority: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestNtfyInput {
    server_url: String,
    topic: String,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default = "default_ntfy_priority")]
    priority: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatePushoverInput {
    #[serde(flatten)]
    flags: CreateFlags,
    user_key: String,
    api_token: String,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    retry: Option<i32>,
    #[serde(default)]
    expire: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdatePushoverInput {
    notification_id: String,
    pushover_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    user_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    api_token: Option<Option<String>>,
    priority: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    retry: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    expire: Option<Option<i32>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestPushoverInput {
    user_key: String,
    api_token: String,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    retry: Option<i32>,
    #[serde(default)]
    expire: Option<i32>,
}

fn encrypt_secret(cipher: &FieldCipher, raw: &str, field: &str) -> Result<String, TrpcError> {
    cipher.encrypt(raw).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            format!("Failed to encrypt {field}"),
        )
    })
}

fn encrypt_required_update(
    cipher: &FieldCipher,
    update: Option<Option<String>>,
    existing: String,
    field: &str,
) -> Result<String, TrpcError> {
    match update {
        None => Ok(existing),
        Some(None) => Ok(String::new()),
        Some(Some(val)) if val.is_empty() => Ok(String::new()),
        Some(Some(val)) => {
            reject_header_control_chars(field, &val)?;
            encrypt_secret(cipher, &val, field)
        }
    }
}

fn encrypt_optional_update(
    cipher: &FieldCipher,
    update: Option<Option<String>>,
    existing: Option<String>,
    field: &str,
) -> Result<Option<String>, TrpcError> {
    match update {
        None => Ok(existing),
        Some(None) => Ok(None),
        Some(Some(val)) if val.is_empty() => Ok(None),
        Some(Some(val)) => {
            reject_header_control_chars(field, &val)?;
            encrypt_secret(cipher, &val, field).map(Some)
        }
    }
}

async fn validate_http_url(field: &str, raw: &str) -> Result<String, TrpcError> {
    let trimmed = validate_non_empty_field(field, raw)?;
    validate_outbound_url(&trimmed, true)
        .await
        .map_err(|_| TrpcError::bad_request(format!("{field} is blocked or invalid")))?;
    Ok(trimmed)
}

fn validate_positive_priority(priority: i32) -> Result<i32, TrpcError> {
    if priority < 1 {
        return Err(TrpcError::bad_request("priority must be at least 1"));
    }
    Ok(priority)
}

fn validate_ntfy_topic(raw: &str) -> Result<String, TrpcError> {
    let trimmed = validate_non_empty_field("topic", raw)?;
    if trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('#') {
        return Err(TrpcError::bad_request("topic contains invalid characters"));
    }
    Ok(trimmed)
}

fn validate_pushover_priority_fields(
    priority: i32,
    retry: Option<i32>,
    expire: Option<i32>,
) -> Result<(i32, Option<i32>, Option<i32>), TrpcError> {
    if !(-2..=2).contains(&priority) {
        return Err(TrpcError::bad_request(
            "priority must be between -2 and 2",
        ));
    }
    if let Some(r) = retry {
        if r < 30 {
            return Err(TrpcError::bad_request("retry must be at least 30"));
        }
    }
    if let Some(e) = expire {
        if !(1..=10800).contains(&e) {
            return Err(TrpcError::bad_request(
                "expire must be between 1 and 10800",
            ));
        }
    }
    if priority == 2 && (retry.is_none() || expire.is_none()) {
        return Err(TrpcError::bad_request(
            "Retry and expire are required for emergency priority (2)",
        ));
    }
    Ok((priority, retry, expire))
}

struct MergedFlags {
    name: String,
    app_deploy: bool,
    app_build_error: bool,
    database_backup: bool,
    dokploy_backup: bool,
    volume_backup: bool,
    dokploy_restart: bool,
    docker_cleanup: bool,
    server_threshold: bool,
    project_ids: Option<Vec<String>>,
}

async fn merge_update_flags(
    services: &AppServices,
    org_id: &str,
    existing: &sqlx::postgres::PgRow,
    flags: UpdateFlags,
) -> Result<MergedFlags, TrpcError> {
    let name = match flags.name {
        Some(n) => validate_non_empty_field("name", &n)?,
        None => existing.get("name"),
    };
    let existing_project_ids: Option<Vec<String>> = existing.get("projectIds");
    let project_ids = match flags.project_ids {
        None => existing_project_ids,
        Some(None) => None,
        Some(Some(ids)) => Some(
            validate_project_ids(services, org_id, &ids, existing_project_ids.as_deref()).await?,
        ),
    };
    Ok(MergedFlags {
        name,
        app_deploy: flags
            .app_deploy
            .unwrap_or_else(|| existing.get("appDeploy")),
        app_build_error: flags
            .app_build_error
            .unwrap_or_else(|| existing.get("appBuildError")),
        database_backup: flags
            .database_backup
            .unwrap_or_else(|| existing.get("databaseBackup")),
        dokploy_backup: flags
            .dokploy_backup
            .unwrap_or_else(|| existing.get("dokployBackup")),
        volume_backup: flags
            .volume_backup
            .unwrap_or_else(|| existing.get("volumeBackup")),
        dokploy_restart: flags
            .dokploy_restart
            .unwrap_or_else(|| existing.get("dokployRestart")),
        docker_cleanup: flags
            .docker_cleanup
            .unwrap_or_else(|| existing.get("dockerCleanup")),
        server_threshold: flags
            .server_threshold
            .unwrap_or_else(|| existing.get("serverThreshold")),
        project_ids,
    })
}

struct NewNotificationRow<'a> {
    notification_id: &'a str,
    org_id: &'a str,
    name: &'a str,
    flags: &'a CreateFlags,
    project_ids: &'a Option<Vec<String>>,
    notification_type: &'a str,
    fk_column: &'a str,
    fk_value: &'a str,
}

async fn insert_notification_row(
    tx: &mut Transaction<'_, Postgres>,
    row: NewNotificationRow<'_>,
) -> Result<(), TrpcError> {
    let NewNotificationRow {
        notification_id,
        org_id,
        name,
        flags,
        project_ids,
        notification_type,
        fk_column,
        fk_value,
    } = row;
    let created_at = naive_to_iso(Utc::now().naive_utc());
    let sql = format!(
        r#"
        INSERT INTO "notification" (
            "notificationId", "name", "appDeploy", "appBuildError", "databaseBackup",
            "volumeBackup", "dokployRestart", "dokployBackup", "dockerCleanup",
            "serverThreshold", "projectIds", "notificationType", "createdAt",
            "{fk_column}", "organizationId"
        ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9,
            $10, $11, $12::"notificationType", $13,
            $14, $15
        )
        "#
    );
    sqlx::query(&sql)
        .bind(notification_id)
        .bind(name)
        .bind(flags.app_deploy)
        .bind(flags.app_build_error)
        .bind(flags.database_backup)
        .bind(flags.volume_backup)
        .bind(flags.dokploy_restart)
        .bind(flags.dokploy_backup)
        .bind(flags.docker_cleanup)
        .bind(flags.server_threshold)
        .bind(project_ids)
        .bind(notification_type)
        .bind(&created_at)
        .bind(fk_value)
        .bind(org_id)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    Ok(())
}

async fn update_notification_row(
    tx: &mut Transaction<'_, Postgres>,
    notification_id: &str,
    org_id: &str,
    flags: &MergedFlags,
) -> Result<(), TrpcError> {
    sqlx::query(
        r#"
        UPDATE "notification"
        SET
            "name" = $1,
            "appDeploy" = $2,
            "appBuildError" = $3,
            "databaseBackup" = $4,
            "dokployBackup" = $5,
            "volumeBackup" = $6,
            "dokployRestart" = $7,
            "dockerCleanup" = $8,
            "serverThreshold" = $9,
            "projectIds" = $10
        WHERE "notificationId" = $11 AND "organizationId" = $12
        "#,
    )
    .bind(&flags.name)
    .bind(flags.app_deploy)
    .bind(flags.app_build_error)
    .bind(flags.database_backup)
    .bind(flags.dokploy_backup)
    .bind(flags.volume_backup)
    .bind(flags.dokploy_restart)
    .bind(flags.docker_cleanup)
    .bind(flags.server_threshold)
    .bind(&flags.project_ids)
    .bind(notification_id)
    .bind(org_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn fetch_notification_with_provider(
    services: &AppServices,
    notification_id: &str,
    org_id: &str,
    provider_key: &str,
    provider_value: Value,
) -> Result<Value, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "notificationId", "name", "appDeploy", "appBuildError", "databaseBackup",
            "volumeBackup", "dokployRestart", "dokployBackup", "dockerCleanup",
            "serverThreshold", "projectIds", "notificationType"::text AS "notificationType",
            "createdAt", "slackId", "telegramId", "discordId", "emailId", "resendId",
            "gotifyId", "ntfyId", "mattermostId", "customId", "larkId", "pushoverId",
            "teamsId", "organizationId"
        FROM "notification"
        WHERE "notificationId" = $1 AND "organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(notification_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

    let mut obj = json!({
        "notificationId": row.get::<String, _>("notificationId"),
        "name": row.get::<String, _>("name"),
        "appDeploy": row.get::<bool, _>("appDeploy"),
        "appBuildError": row.get::<bool, _>("appBuildError"),
        "databaseBackup": row.get::<bool, _>("databaseBackup"),
        "volumeBackup": row.get::<bool, _>("volumeBackup"),
        "dokployRestart": row.get::<bool, _>("dokployRestart"),
        "dokployBackup": row.get::<bool, _>("dokployBackup"),
        "dockerCleanup": row.get::<bool, _>("dockerCleanup"),
        "serverThreshold": row.get::<bool, _>("serverThreshold"),
        "projectIds": row.get::<Option<Vec<String>>, _>("projectIds"),
        "notificationType": row.get::<String, _>("notificationType"),
        "createdAt": row.get::<String, _>("createdAt"),
        "slackId": row.get::<Option<String>, _>("slackId"),
        "telegramId": row.get::<Option<String>, _>("telegramId"),
        "discordId": row.get::<Option<String>, _>("discordId"),
        "emailId": row.get::<Option<String>, _>("emailId"),
        "resendId": row.get::<Option<String>, _>("resendId"),
        "gotifyId": row.get::<Option<String>, _>("gotifyId"),
        "ntfyId": row.get::<Option<String>, _>("ntfyId"),
        "mattermostId": row.get::<Option<String>, _>("mattermostId"),
        "customId": row.get::<Option<String>, _>("customId"),
        "larkId": row.get::<Option<String>, _>("larkId"),
        "pushoverId": row.get::<Option<String>, _>("pushoverId"),
        "teamsId": row.get::<Option<String>, _>("teamsId"),
        "organizationId": row.get::<String, _>("organizationId"),
    });
    if let Some(map) = obj.as_object_mut() {
        map.insert(provider_key.to_owned(), provider_value);
    }
    Ok(obj)
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    register_slack(router, Arc::clone(&services));
    register_discord(router, Arc::clone(&services));
    register_telegram(router, Arc::clone(&services));
    register_gotify(router, Arc::clone(&services));
    register_ntfy(router, Arc::clone(&services));
    register_pushover(router, Arc::clone(&services));
    register_mattermost(router, Arc::clone(&services));
    register_teams(router, Arc::clone(&services));
    register_lark(router, Arc::clone(&services));
    register_resend(router, Arc::clone(&services));
    register_custom(router, services);
}

fn register_slack(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createSlack
    let s = Arc::clone(&services);
    router.register_mutation("notification.createSlack", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateSlackInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            if let Some(ch) = req.channel.as_deref() {
                reject_header_control_chars("channel", ch)?;
            }
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_webhook = encrypt_secret(&s.cipher, &webhook_url, "webhookUrl")?;
            let slack_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "slack" ("slackId", "webhookUrl", "channel") VALUES ($1, $2, $3)"#,
            )
            .bind(&slack_id)
            .bind(&enc_webhook)
            .bind(&req.channel)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "slack",
                    fk_column: "slackId",
                    fk_value: &slack_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "slack",
                json!({ "slackId": slack_id, "channel": req.channel }),
            )
            .await
        }
    });

    // notification.updateSlack
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateSlack", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateSlackInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."slackId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."webhookUrl", p."channel"
                FROM "notification" n
                INNER JOIN "slack" p ON p."slackId" = n."slackId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_slack_id: String = existing.get("slackId");
            if existing_slack_id != req.slack_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let webhook_update = match req.webhook_url {
                Some(Some(url)) if !url.is_empty() => {
                    Some(Some(validate_http_url("webhookUrl", &url).await?))
                }
                other => other,
            };
            let stored_webhook = encrypt_required_update(
                &s.cipher,
                webhook_update,
                existing.get("webhookUrl"),
                "webhookUrl",
            )?;
            let channel: Option<String> = match req.channel {
                None => existing.get("channel"),
                Some(None) => None,
                Some(Some(ch)) => {
                    reject_header_control_chars("channel", &ch)?;
                    Some(ch)
                }
            };

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "slack" SET "webhookUrl" = $1, "channel" = $2 WHERE "slackId" = $3"#,
            )
            .bind(&stored_webhook)
            .bind(&channel)
            .bind(&existing_slack_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "slack",
                json!({ "slackId": existing_slack_id, "channel": channel }),
            )
            .await
        }
    });

    // notification.testSlackConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testSlackConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestSlackInput = parse_input(input)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            if let Some(ch) = req.channel.as_deref() {
                reject_header_control_chars("channel", ch)?;
            }

            let client = build_http_client(HTTP_TIMEOUT)?;
            let payload = json!({
                "channel": req.channel,
                "text": "Hi, From Dokploy 👋",
            });
            let resp = client
                .post(&webhook_url)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Slack test notification request failed");
                    TrpcError::bad_request("Failed to send Slack notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Slack notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_discord(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createDiscord
    let s = Arc::clone(&services);
    router.register_mutation("notification.createDiscord", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateDiscordInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_webhook = encrypt_secret(&s.cipher, &webhook_url, "webhookUrl")?;
            let discord_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "discord" ("discordId", "webhookUrl", "decoration") VALUES ($1, $2, $3)"#,
            )
            .bind(&discord_id)
            .bind(&enc_webhook)
            .bind(req.decoration)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "discord",
                    fk_column: "discordId",
                    fk_value: &discord_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "discord",
                json!({ "discordId": discord_id, "decoration": req.decoration }),
            )
            .await
        }
    });

    // notification.updateDiscord
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateDiscord", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateDiscordInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."discordId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."webhookUrl", p."decoration"
                FROM "notification" n
                INNER JOIN "discord" p ON p."discordId" = n."discordId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_discord_id: String = existing.get("discordId");
            if existing_discord_id != req.discord_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let webhook_update = match req.webhook_url {
                Some(Some(url)) if !url.is_empty() => {
                    Some(Some(validate_http_url("webhookUrl", &url).await?))
                }
                other => other,
            };
            let stored_webhook = encrypt_required_update(
                &s.cipher,
                webhook_update,
                existing.get("webhookUrl"),
                "webhookUrl",
            )?;
            let decoration: Option<bool> = match req.decoration {
                None => existing.get("decoration"),
                Some(val) => val,
            };

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "discord" SET "webhookUrl" = $1, "decoration" = $2 WHERE "discordId" = $3"#,
            )
            .bind(&stored_webhook)
            .bind(decoration)
            .bind(&existing_discord_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "discord",
                json!({ "discordId": existing_discord_id, "decoration": decoration }),
            )
            .await
        }
    });

    // notification.testDiscordConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testDiscordConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestDiscordInput = parse_input(input)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            let decorated = req.decoration.unwrap_or(false);
            let title = if decorated {
                "> `🤚` - Test Notification"
            } else {
                "`🤚` - Test Notification"
            };
            let description = if decorated {
                "> Hi, From Dokploy 👋"
            } else {
                "Hi, From Dokploy 👋"
            };

            let client = build_http_client(HTTP_TIMEOUT)?;
            let payload = json!({
                "embeds": [{
                    "title": title,
                    "description": description,
                    "color": 0x00f3_f7f4,
                }],
            });
            let resp = client
                .post(&webhook_url)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Discord test notification request failed");
                    TrpcError::bad_request("Failed to send Discord notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Discord notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_telegram(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createTelegram
    let s = Arc::clone(&services);
    router.register_mutation("notification.createTelegram", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateTelegramInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let bot_token = validate_non_empty_field("botToken", &req.bot_token)?;
            let chat_id = validate_non_empty_field("chatId", &req.chat_id)?;
            if let Some(tid) = req.message_thread_id.as_deref() {
                reject_header_control_chars("messageThreadId", tid)?;
            }
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_token = encrypt_secret(&s.cipher, &bot_token, "botToken")?;
            let telegram_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "telegram" ("telegramId", "botToken", "chatId", "messageThreadId") VALUES ($1, $2, $3, $4)"#,
            )
            .bind(&telegram_id)
            .bind(&enc_token)
            .bind(&chat_id)
            .bind(&req.message_thread_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "telegram",
                    fk_column: "telegramId",
                    fk_value: &telegram_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "telegram",
                json!({
                    "telegramId": telegram_id,
                    "chatId": chat_id,
                    "messageThreadId": req.message_thread_id,
                }),
            )
            .await
        }
    });

    // notification.updateTelegram
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateTelegram", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateTelegramInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."telegramId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."botToken", p."chatId", p."messageThreadId"
                FROM "notification" n
                INNER JOIN "telegram" p ON p."telegramId" = n."telegramId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_telegram_id: String = existing.get("telegramId");
            if existing_telegram_id != req.telegram_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let stored_token = encrypt_required_update(
                &s.cipher,
                req.bot_token,
                existing.get("botToken"),
                "botToken",
            )?;
            let chat_id = match req.chat_id {
                Some(c) => validate_non_empty_field("chatId", &c)?,
                None => existing.get("chatId"),
            };
            let message_thread_id: Option<String> = match req.message_thread_id {
                None => existing.get("messageThreadId"),
                Some(None) => None,
                Some(Some(tid)) => {
                    reject_header_control_chars("messageThreadId", &tid)?;
                    Some(tid)
                }
            };

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "telegram" SET "botToken" = $1, "chatId" = $2, "messageThreadId" = $3 WHERE "telegramId" = $4"#,
            )
            .bind(&stored_token)
            .bind(&chat_id)
            .bind(&message_thread_id)
            .bind(&existing_telegram_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "telegram",
                json!({
                    "telegramId": existing_telegram_id,
                    "chatId": chat_id,
                    "messageThreadId": message_thread_id,
                }),
            )
            .await
        }
    });

    // notification.testTelegramConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testTelegramConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestTelegramInput = parse_input(input)?;
            let bot_token = validate_non_empty_field("botToken", &req.bot_token)?;
            let chat_id = validate_non_empty_field("chatId", &req.chat_id)?;
            if bot_token.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'/' | b'?' | b'#' | b'\\')
            }) {
                return Err(TrpcError::bad_request("Invalid botToken format"));
            }
            if let Some(tid) = req.message_thread_id.as_deref() {
                reject_header_control_chars("messageThreadId", tid)?;
            }

            let url = format!("https://api.telegram.org/bot{bot_token}/sendMessage");
            let mut payload = json!({
                "chat_id": chat_id,
                "text": "Hi, From Dokploy 👋",
                "parse_mode": "HTML",
                "disable_web_page_preview": true,
            });
            if let Some(tid) = req.message_thread_id.filter(|v| !v.is_empty()) {
                payload["message_thread_id"] = Value::String(tid);
            }

            let client = build_http_client(HTTP_TIMEOUT)?;
            let resp = client
                .post(&url)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Telegram test notification request failed");
                    TrpcError::bad_request("Failed to send Telegram notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Telegram notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_gotify(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createGotify
    let s = Arc::clone(&services);
    router.register_mutation("notification.createGotify", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateGotifyInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let server_url = validate_http_url("serverUrl", &req.server_url).await?;
            let app_token = validate_non_empty_field("appToken", &req.app_token)?;
            let priority = validate_positive_priority(req.priority)?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_token = encrypt_secret(&s.cipher, &app_token, "appToken")?;
            let gotify_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "gotify" ("gotifyId", "serverUrl", "appToken", "priority", "decoration") VALUES ($1, $2, $3, $4, $5)"#,
            )
            .bind(&gotify_id)
            .bind(&server_url)
            .bind(&enc_token)
            .bind(priority)
            .bind(req.decoration)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "gotify",
                    fk_column: "gotifyId",
                    fk_value: &gotify_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "gotify",
                json!({
                    "gotifyId": gotify_id,
                    "serverUrl": server_url,
                    "priority": priority,
                    "decoration": req.decoration,
                }),
            )
            .await
        }
    });

    // notification.updateGotify
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateGotify", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateGotifyInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."gotifyId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."serverUrl", p."appToken", p."priority", p."decoration"
                FROM "notification" n
                INNER JOIN "gotify" p ON p."gotifyId" = n."gotifyId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_gotify_id: String = existing.get("gotifyId");
            if existing_gotify_id != req.gotify_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let server_url = match req.server_url {
                Some(u) => validate_http_url("serverUrl", &u).await?,
                None => existing.get("serverUrl"),
            };
            let stored_token = encrypt_required_update(
                &s.cipher,
                req.app_token,
                existing.get("appToken"),
                "appToken",
            )?;
            let priority = validate_positive_priority(
                req.priority.unwrap_or_else(|| existing.get("priority")),
            )?;
            let decoration: Option<bool> = match req.decoration {
                None => existing.get("decoration"),
                Some(val) => val,
            };

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "gotify" SET "serverUrl" = $1, "appToken" = $2, "priority" = $3, "decoration" = $4 WHERE "gotifyId" = $5"#,
            )
            .bind(&server_url)
            .bind(&stored_token)
            .bind(priority)
            .bind(decoration)
            .bind(&existing_gotify_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "gotify",
                json!({
                    "gotifyId": existing_gotify_id,
                    "serverUrl": server_url,
                    "priority": priority,
                    "decoration": decoration,
                }),
            )
            .await
        }
    });

    // notification.testGotifyConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testGotifyConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestGotifyInput = parse_input(input)?;
            let server_url = validate_http_url("serverUrl", &req.server_url).await?;
            let app_token = validate_non_empty_field("appToken", &req.app_token)?;
            let priority = validate_positive_priority(req.priority)?;

            let url = format!("{}/message", server_url.trim_end_matches('/'));
            let client = build_http_client(HTTP_TIMEOUT)?;
            let payload = json!({
                "title": "Test Notification",
                "message": "Hi, From Dokploy 👋",
                "priority": priority,
                "extras": {
                    "client::display": {
                        "contentType": "text/plain",
                    },
                },
            });
            let resp = client
                .post(&url)
                .header("X-Gotify-Key", app_token)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Gotify test notification request failed");
                    TrpcError::bad_request("Failed to send Gotify notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Gotify notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_ntfy(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createNtfy
    let s = Arc::clone(&services);
    router.register_mutation("notification.createNtfy", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateNtfyInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let server_url = validate_http_url("serverUrl", &req.server_url).await?;
            let topic = validate_ntfy_topic(&req.topic)?;
            let priority = validate_positive_priority(req.priority)?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_token = match req.access_token.as_deref() {
                Some(tok) if !tok.is_empty() => {
                    reject_header_control_chars("accessToken", tok)?;
                    Some(encrypt_secret(&s.cipher, tok, "accessToken")?)
                }
                _ => None,
            };
            let ntfy_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "ntfy" ("ntfyId", "serverUrl", "topic", "accessToken", "priority") VALUES ($1, $2, $3, $4, $5)"#,
            )
            .bind(&ntfy_id)
            .bind(&server_url)
            .bind(&topic)
            .bind(&enc_token)
            .bind(priority)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "ntfy",
                    fk_column: "ntfyId",
                    fk_value: &ntfy_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "ntfy",
                json!({
                    "ntfyId": ntfy_id,
                    "serverUrl": server_url,
                    "topic": topic,
                    "priority": priority,
                }),
            )
            .await
        }
    });

    // notification.updateNtfy
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateNtfy", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateNtfyInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."ntfyId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."serverUrl", p."topic", p."accessToken", p."priority"
                FROM "notification" n
                INNER JOIN "ntfy" p ON p."ntfyId" = n."ntfyId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_ntfy_id: String = existing.get("ntfyId");
            if existing_ntfy_id != req.ntfy_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let server_url = match req.server_url {
                Some(u) => validate_http_url("serverUrl", &u).await?,
                None => existing.get("serverUrl"),
            };
            let topic = match req.topic {
                Some(t) => validate_ntfy_topic(&t)?,
                None => existing.get("topic"),
            };
            let stored_token = encrypt_optional_update(
                &s.cipher,
                req.access_token,
                existing.get("accessToken"),
                "accessToken",
            )?;
            let priority = validate_positive_priority(
                req.priority.unwrap_or_else(|| existing.get("priority")),
            )?;

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "ntfy" SET "serverUrl" = $1, "topic" = $2, "accessToken" = $3, "priority" = $4 WHERE "ntfyId" = $5"#,
            )
            .bind(&server_url)
            .bind(&topic)
            .bind(&stored_token)
            .bind(priority)
            .bind(&existing_ntfy_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "ntfy",
                json!({
                    "ntfyId": existing_ntfy_id,
                    "serverUrl": server_url,
                    "topic": topic,
                    "priority": priority,
                }),
            )
            .await
        }
    });

    // notification.testNtfyConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testNtfyConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestNtfyInput = parse_input(input)?;
            let server_url = validate_http_url("serverUrl", &req.server_url).await?;
            let topic = validate_ntfy_topic(&req.topic)?;
            let priority = validate_positive_priority(req.priority)?;

            let url = format!("{}/{}", server_url.trim_end_matches('/'), topic);
            let client = build_http_client(HTTP_TIMEOUT)?;
            let mut builder = client
                .post(&url)
                .header("X-Priority", priority.to_string())
                .header("X-Title", "Test Notification")
                .header("X-Tags", "")
                .header(
                    "X-Actions",
                    "view, visit Dokploy on Github, https://github.com/dokploy/dokploy, clear=true;",
                )
                .body("Hi, From Dokploy 👋");

            if let Some(tok) = req.access_token.as_deref().filter(|v| !v.is_empty()) {
                reject_header_control_chars("accessToken", tok)?;
                builder = builder.header("Authorization", format!("Bearer {tok}"));
            }

            let resp = builder.send().await.map_err(|err| {
                tracing::warn!(error = %err.without_url(), "Ntfy test notification request failed");
                TrpcError::bad_request("Failed to send ntfy notification")
            })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send ntfy notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_pushover(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createPushover
    let s = Arc::clone(&services);
    router.register_mutation("notification.createPushover", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreatePushoverInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let user_key = validate_non_empty_field("userKey", &req.user_key)?;
            let api_token = validate_non_empty_field("apiToken", &req.api_token)?;
            let (priority, retry, expire) =
                validate_pushover_priority_fields(req.priority, req.retry, req.expire)?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_user_key = encrypt_secret(&s.cipher, &user_key, "userKey")?;
            let enc_api_token = encrypt_secret(&s.cipher, &api_token, "apiToken")?;
            let pushover_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "pushover" ("pushoverId", "userKey", "apiToken", "priority", "retry", "expire") VALUES ($1, $2, $3, $4, $5, $6)"#,
            )
            .bind(&pushover_id)
            .bind(&enc_user_key)
            .bind(&enc_api_token)
            .bind(priority)
            .bind(retry)
            .bind(expire)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "pushover",
                    fk_column: "pushoverId",
                    fk_value: &pushover_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "pushover",
                json!({
                    "pushoverId": pushover_id,
                    "priority": priority,
                    "retry": retry,
                    "expire": expire,
                }),
            )
            .await
        }
    });

    // notification.updatePushover
    let s = Arc::clone(&services);
    router.register_mutation("notification.updatePushover", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdatePushoverInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."pushoverId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."userKey", p."apiToken", p."priority", p."retry", p."expire"
                FROM "notification" n
                INNER JOIN "pushover" p ON p."pushoverId" = n."pushoverId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_pushover_id: String = existing.get("pushoverId");
            if existing_pushover_id != req.pushover_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let stored_user_key = encrypt_required_update(
                &s.cipher,
                req.user_key,
                existing.get("userKey"),
                "userKey",
            )?;
            let stored_api_token = encrypt_required_update(
                &s.cipher,
                req.api_token,
                existing.get("apiToken"),
                "apiToken",
            )?;
            let priority = req.priority.unwrap_or_else(|| existing.get("priority"));
            let retry: Option<i32> = match req.retry {
                None => existing.get("retry"),
                Some(v) => v,
            };
            let expire: Option<i32> = match req.expire {
                None => existing.get("expire"),
                Some(v) => v,
            };
            let (priority, retry, expire) =
                validate_pushover_priority_fields(priority, retry, expire)?;

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "pushover" SET "userKey" = $1, "apiToken" = $2, "priority" = $3, "retry" = $4, "expire" = $5 WHERE "pushoverId" = $6"#,
            )
            .bind(&stored_user_key)
            .bind(&stored_api_token)
            .bind(priority)
            .bind(retry)
            .bind(expire)
            .bind(&existing_pushover_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "pushover",
                json!({
                    "pushoverId": existing_pushover_id,
                    "priority": priority,
                    "retry": retry,
                    "expire": expire,
                }),
            )
            .await
        }
    });

    // notification.testPushoverConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testPushoverConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestPushoverInput = parse_input(input)?;
            let user_key = validate_non_empty_field("userKey", &req.user_key)?;
            let api_token = validate_non_empty_field("apiToken", &req.api_token)?;
            let (priority, retry, expire) =
                validate_pushover_priority_fields(req.priority, req.retry, req.expire)?;

            let mut form: Vec<(&str, String)> = vec![
                ("token", api_token),
                ("user", user_key),
                ("title", "Test Notification".to_owned()),
                ("message", "Hi, From Dokploy 👋".to_owned()),
                ("priority", priority.to_string()),
            ];
            if priority == 2 {
                form.push(("retry", retry.unwrap_or(30).to_string()));
                form.push(("expire", expire.unwrap_or(3600).to_string()));
            }

            let client = build_http_client(HTTP_TIMEOUT)?;
            let resp = client
                .post("https://api.pushover.net/1/messages.json")
                .form(&form)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Pushover test notification request failed");
                    TrpcError::bad_request("Failed to send Pushover notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Pushover notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

// ============================================================================
// Batch B: Mattermost, Teams, Lark, Resend, Custom
// ============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateMattermostInput {
    #[serde(flatten)]
    flags: CreateFlags,
    webhook_url: String,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMattermostInput {
    notification_id: String,
    mattermost_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    webhook_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    channel: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    username: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestMattermostInput {
    webhook_url: String,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTeamsInput {
    #[serde(flatten)]
    flags: CreateFlags,
    webhook_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateTeamsInput {
    notification_id: String,
    teams_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    webhook_url: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestTeamsInput {
    webhook_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateLarkInput {
    #[serde(flatten)]
    flags: CreateFlags,
    webhook_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateLarkInput {
    notification_id: String,
    lark_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    webhook_url: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestLarkInput {
    webhook_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateResendInput {
    #[serde(flatten)]
    flags: CreateFlags,
    api_key: String,
    from_address: String,
    to_addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateResendInput {
    notification_id: String,
    resend_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    api_key: Option<Option<String>>,
    from_address: Option<String>,
    to_addresses: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestResendInput {
    api_key: String,
    from_address: String,
    to_addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateCustomInput {
    #[serde(flatten)]
    flags: CreateFlags,
    endpoint: String,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateCustomInput {
    notification_id: String,
    custom_id: String,
    #[serde(flatten)]
    flags: UpdateFlags,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    endpoint: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    headers: Option<Option<BTreeMap<String, String>>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestCustomInput {
    endpoint: String,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
}

fn validate_custom_headers(
    headers: &BTreeMap<String, String>,
) -> Result<Vec<(HeaderName, HeaderValue)>, TrpcError> {
    let mut validated = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        reject_header_control_chars("headers", name)?;
        reject_header_control_chars("headers", value)?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(TrpcError::bad_request("Custom header name must not be empty"));
        }
        let lower = trimmed_name.to_ascii_lowercase();
        if lower == "host" || lower == "content-length" {
            return Err(TrpcError::bad_request(format!(
                "Custom header '{trimmed_name}' is not allowed"
            )));
        }
        let hdr_name = HeaderName::from_bytes(trimmed_name.as_bytes())
            .map_err(|_| TrpcError::bad_request("Invalid custom header name"))?;
        let hdr_val = HeaderValue::from_str(value)
            .map_err(|_| TrpcError::bad_request("Invalid custom header value"))?;
        validated.push((hdr_name, hdr_val));
    }
    Ok(validated)
}

fn encrypt_custom_headers(
    cipher: &FieldCipher,
    headers: Option<&BTreeMap<String, String>>,
) -> Result<Option<Value>, TrpcError> {
    let Some(map) = headers else {
        return Ok(None);
    };
    validate_custom_headers(map)?;
    if map.is_empty() {
        return Ok(None);
    }
    let json_str = serde_json::to_string(map).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to serialize custom headers",
        )
    })?;
    let encrypted = encrypt_secret(cipher, &json_str, "headers")?;
    Ok(Some(Value::String(encrypted)))
}

fn register_mattermost(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createMattermost
    let s = Arc::clone(&services);
    router.register_mutation("notification.createMattermost", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateMattermostInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            if let Some(ch) = req.channel.as_deref() {
                reject_header_control_chars("channel", ch)?;
            }
            if let Some(un) = req.username.as_deref() {
                reject_header_control_chars("username", un)?;
            }
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_webhook = encrypt_secret(&s.cipher, &webhook_url, "webhookUrl")?;
            let mattermost_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "mattermost" ("mattermostId", "webhookUrl", "channel", "username") VALUES ($1, $2, $3, $4)"#,
            )
            .bind(&mattermost_id)
            .bind(&enc_webhook)
            .bind(&req.channel)
            .bind(&req.username)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "mattermost",
                    fk_column: "mattermostId",
                    fk_value: &mattermost_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "mattermost",
                json!({
                    "mattermostId": mattermost_id,
                    "channel": req.channel,
                    "username": req.username,
                }),
            )
            .await
        }
    });

    // notification.updateMattermost
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateMattermost", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateMattermostInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."mattermostId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."webhookUrl", p."channel", p."username"
                FROM "notification" n
                INNER JOIN "mattermost" p ON p."mattermostId" = n."mattermostId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_id: String = existing.get("mattermostId");
            if existing_id != req.mattermost_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let webhook_update = match req.webhook_url {
                Some(Some(url)) if !url.is_empty() => {
                    Some(Some(validate_http_url("webhookUrl", &url).await?))
                }
                other => other,
            };
            let stored_webhook = encrypt_required_update(
                &s.cipher,
                webhook_update,
                existing.get("webhookUrl"),
                "webhookUrl",
            )?;
            let channel: Option<String> = match req.channel {
                None => existing.get("channel"),
                Some(None) => None,
                Some(Some(ch)) => {
                    reject_header_control_chars("channel", &ch)?;
                    Some(ch)
                }
            };
            let username: Option<String> = match req.username {
                None => existing.get("username"),
                Some(None) => None,
                Some(Some(un)) => {
                    reject_header_control_chars("username", &un)?;
                    Some(un)
                }
            };

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "mattermost" SET "webhookUrl" = $1, "channel" = $2, "username" = $3 WHERE "mattermostId" = $4"#,
            )
            .bind(&stored_webhook)
            .bind(&channel)
            .bind(&username)
            .bind(&existing_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "mattermost",
                json!({
                    "mattermostId": existing_id,
                    "channel": channel,
                    "username": username,
                }),
            )
            .await
        }
    });

    // notification.testMattermostConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testMattermostConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestMattermostInput = parse_input(input)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            if let Some(ch) = req.channel.as_deref() {
                reject_header_control_chars("channel", ch)?;
            }
            if let Some(un) = req.username.as_deref() {
                reject_header_control_chars("username", un)?;
            }

            let username = req
                .username
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("Dokploy Bot");
            let mut payload = json!({
                "text": "Hi, From Dokploy 👋",
                "username": username,
            });
            if let Some(ch) = req.channel.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                let normalized = ch.strip_prefix('#').unwrap_or(ch);
                payload["channel"] = Value::String(format!("#{normalized}"));
            }

            let client = build_http_client(HTTP_TIMEOUT)?;
            let resp = client
                .post(&webhook_url)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Mattermost test notification request failed");
                    TrpcError::bad_request("Failed to send Mattermost notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Mattermost notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_teams(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createTeams
    let s = Arc::clone(&services);
    router.register_mutation("notification.createTeams", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateTeamsInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_webhook = encrypt_secret(&s.cipher, &webhook_url, "webhookUrl")?;
            let teams_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(r#"INSERT INTO "teams" ("teamsId", "webhookUrl") VALUES ($1, $2)"#)
                .bind(&teams_id)
                .bind(&enc_webhook)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "teams",
                    fk_column: "teamsId",
                    fk_value: &teams_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "teams",
                json!({ "teamsId": teams_id }),
            )
            .await
        }
    });

    // notification.updateTeams
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateTeams", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateTeamsInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."teamsId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."webhookUrl"
                FROM "notification" n
                INNER JOIN "teams" p ON p."teamsId" = n."teamsId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_id: String = existing.get("teamsId");
            if existing_id != req.teams_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let webhook_update = match req.webhook_url {
                Some(Some(url)) if !url.is_empty() => {
                    Some(Some(validate_http_url("webhookUrl", &url).await?))
                }
                other => other,
            };
            let stored_webhook = encrypt_required_update(
                &s.cipher,
                webhook_update,
                existing.get("webhookUrl"),
                "webhookUrl",
            )?;

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(r#"UPDATE "teams" SET "webhookUrl" = $1 WHERE "teamsId" = $2"#)
                .bind(&stored_webhook)
                .bind(&existing_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "teams",
                json!({ "teamsId": existing_id }),
            )
            .await
        }
    });

    // notification.testTeamsConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testTeamsConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestTeamsInput = parse_input(input)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;

            let payload = json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "type": "AdaptiveCard",
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "text": "🤚 Test Notification",
                                "size": "Medium",
                                "weight": "Bolder",
                                "wrap": true,
                            },
                            {
                                "type": "FactSet",
                                "facts": [{
                                    "title": "Message",
                                    "value": "Hi, From Dokploy 👋",
                                }],
                            },
                        ],
                    },
                }],
            });

            let client = build_http_client(HTTP_TIMEOUT)?;
            let resp = client
                .post(&webhook_url)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Teams test notification request failed");
                    TrpcError::bad_request("Failed to send Teams notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Teams notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_lark(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createLark
    let s = Arc::clone(&services);
    router.register_mutation("notification.createLark", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateLarkInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_webhook = encrypt_secret(&s.cipher, &webhook_url, "webhookUrl")?;
            let lark_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(r#"INSERT INTO "lark" ("larkId", "webhookUrl") VALUES ($1, $2)"#)
                .bind(&lark_id)
                .bind(&enc_webhook)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "lark",
                    fk_column: "larkId",
                    fk_value: &lark_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "lark",
                json!({ "larkId": lark_id }),
            )
            .await
        }
    });

    // notification.updateLark
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateLark", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateLarkInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."larkId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."webhookUrl"
                FROM "notification" n
                INNER JOIN "lark" p ON p."larkId" = n."larkId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_id: String = existing.get("larkId");
            if existing_id != req.lark_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let webhook_update = match req.webhook_url {
                Some(Some(url)) if !url.is_empty() => {
                    Some(Some(validate_http_url("webhookUrl", &url).await?))
                }
                other => other,
            };
            let stored_webhook = encrypt_required_update(
                &s.cipher,
                webhook_update,
                existing.get("webhookUrl"),
                "webhookUrl",
            )?;

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(r#"UPDATE "lark" SET "webhookUrl" = $1 WHERE "larkId" = $2"#)
                .bind(&stored_webhook)
                .bind(&existing_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "lark",
                json!({ "larkId": existing_id }),
            )
            .await
        }
    });

    // notification.testLarkConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testLarkConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestLarkInput = parse_input(input)?;
            let webhook_url = validate_http_url("webhookUrl", &req.webhook_url).await?;

            let payload = json!({
                "msg_type": "text",
                "content": {
                    "text": "Hi, From Dokploy 👋",
                },
            });

            let client = build_http_client(HTTP_TIMEOUT)?;
            let resp = client
                .post(&webhook_url)
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Lark test notification request failed");
                    TrpcError::bad_request("Failed to send Lark notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Lark notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_resend(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createResend
    let s = Arc::clone(&services);
    router.register_mutation("notification.createResend", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateResendInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let api_key = validate_non_empty_field("apiKey", &req.api_key)?;
            let (from_address, to_addresses) =
                validate_addresses(&req.from_address, &req.to_addresses)?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_api_key = encrypt_secret(&s.cipher, &api_key, "apiKey")?;
            let resend_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "resend" ("resendId", "apiKey", "fromAddress", "toAddress") VALUES ($1, $2, $3, $4)"#,
            )
            .bind(&resend_id)
            .bind(&enc_api_key)
            .bind(&from_address)
            .bind(&to_addresses)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "resend",
                    fk_column: "resendId",
                    fk_value: &resend_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "resend",
                json!({
                    "resendId": resend_id,
                    "fromAddress": from_address,
                    "toAddresses": to_addresses,
                }),
            )
            .await
        }
    });

    // notification.updateResend
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateResend", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateResendInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."resendId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."apiKey", p."fromAddress", p."toAddress"
                FROM "notification" n
                INNER JOIN "resend" p ON p."resendId" = n."resendId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_id: String = existing.get("resendId");
            if existing_id != req.resend_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let stored_api_key = encrypt_required_update(
                &s.cipher,
                req.api_key,
                existing.get("apiKey"),
                "apiKey",
            )?;
            let raw_from = req
                .from_address
                .unwrap_or_else(|| existing.get("fromAddress"));
            let raw_to = req
                .to_addresses
                .unwrap_or_else(|| existing.get("toAddress"));
            let (from_address, to_addresses) = validate_addresses(&raw_from, &raw_to)?;

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "resend" SET "apiKey" = $1, "fromAddress" = $2, "toAddress" = $3 WHERE "resendId" = $4"#,
            )
            .bind(&stored_api_key)
            .bind(&from_address)
            .bind(&to_addresses)
            .bind(&existing_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "resend",
                json!({
                    "resendId": existing_id,
                    "fromAddress": from_address,
                    "toAddresses": to_addresses,
                }),
            )
            .await
        }
    });

    // notification.testResendConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testResendConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestResendInput = parse_input(input)?;
            let api_key = validate_non_empty_field("apiKey", &req.api_key)?;
            let (from_address, to_addresses) =
                validate_addresses(&req.from_address, &req.to_addresses)?;

            let payload = json!({
                "from": from_address,
                "to": to_addresses,
                "subject": "Test Email",
                "html": "<p>Hi, From Dokploy 👋</p>",
            });

            let client = build_http_client(HTTP_TIMEOUT)?;
            let resp = client
                .post("https://api.resend.com/emails")
                .header("Authorization", format!("Bearer {api_key}"))
                .json(&payload)
                .send()
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err.without_url(), "Resend test notification request failed");
                    TrpcError::bad_request("Failed to send Resend notification")
                })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send Resend notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}

fn register_custom(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.createCustom
    let s = Arc::clone(&services);
    router.register_mutation("notification.createCustom", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateCustomInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.flags.name)?;
            let endpoint = validate_http_url("endpoint", &req.endpoint).await?;
            let enc_headers = encrypt_custom_headers(&s.cipher, req.headers.as_ref())?;
            let project_ids = match req.flags.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let enc_endpoint = encrypt_secret(&s.cipher, &endpoint, "endpoint")?;
            let custom_id = generate_id();
            let notification_id = generate_id();

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            sqlx::query(
                r#"INSERT INTO "custom" ("customId", "endpoint", "headers") VALUES ($1, $2, $3)"#,
            )
            .bind(&custom_id)
            .bind(&enc_endpoint)
            .bind(&enc_headers)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            insert_notification_row(
                &mut tx,
                NewNotificationRow {
                    notification_id: &notification_id,
                    org_id: &org_id,
                    name: &name,
                    flags: &req.flags,
                    project_ids: &project_ids,
                    notification_type: "custom",
                    fk_column: "customId",
                    fk_value: &custom_id,
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &notification_id,
                &org_id,
                "custom",
                json!({ "customId": custom_id }),
            )
            .await
        }
    });

    // notification.updateCustom
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateCustom", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateCustomInput = parse_input(input)?;
            let existing = sqlx::query(
                r#"
                SELECT n."notificationId", n."customId", n."name", n."appDeploy", n."appBuildError",
                       n."databaseBackup", n."volumeBackup", n."dokployRestart", n."dokployBackup",
                       n."dockerCleanup", n."serverThreshold", n."projectIds",
                       p."endpoint", p."headers"
                FROM "notification" n
                INNER JOIN "custom" p ON p."customId" = n."customId"
                WHERE n."notificationId" = $1 AND n."organizationId" = $2
                LIMIT 1
                "#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;

            let existing_id: String = existing.get("customId");
            if existing_id != req.custom_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let flags = merge_update_flags(&s, &org_id, &existing, req.flags).await?;
            let endpoint_update = match req.endpoint {
                Some(Some(url)) if !url.is_empty() => {
                    Some(Some(validate_http_url("endpoint", &url).await?))
                }
                other => other,
            };
            let stored_endpoint = encrypt_required_update(
                &s.cipher,
                endpoint_update,
                existing.get("endpoint"),
                "endpoint",
            )?;
            let stored_headers: Option<Value> = match req.headers {
                None => existing.get("headers"),
                Some(None) => None,
                Some(Some(map)) => encrypt_custom_headers(&s.cipher, Some(&map))?,
            };

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;
            update_notification_row(&mut tx, &req.notification_id, &org_id, &flags).await?;
            sqlx::query(
                r#"UPDATE "custom" SET "endpoint" = $1, "headers" = $2 WHERE "customId" = $3"#,
            )
            .bind(&stored_endpoint)
            .bind(&stored_headers)
            .bind(&existing_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_with_provider(
                &s,
                &req.notification_id,
                &org_id,
                "custom",
                json!({ "customId": existing_id }),
            )
            .await
        }
    });

    // notification.testCustomConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testCustomConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestCustomInput = parse_input(input)?;
            let endpoint = validate_http_url("endpoint", &req.endpoint).await?;
            let validated_headers = match req.headers.as_ref() {
                Some(map) => validate_custom_headers(map)?,
                None => Vec::new(),
            };

            let payload = json!({
                "title": "Test Notification",
                "message": "Hi, From Dokploy 👋",
                "timestamp": Utc::now().to_rfc3339(),
            });

            let client = build_http_client(HTTP_TIMEOUT)?;
            let mut builder = client
                .post(&endpoint)
                .header("Content-Type", "application/json");
            for (name, value) in validated_headers {
                builder = builder.header(name, value);
            }

            let resp = builder.json(&payload).send().await.map_err(|err| {
                tracing::warn!(error = %err.without_url(), "Custom test notification request failed");
                TrpcError::bad_request("Failed to send custom notification")
            })?;
            if !resp.status().is_success() {
                return Err(TrpcError::bad_request(format!(
                    "Failed to send custom notification: {}",
                    resp.status()
                )));
            }
            Ok(json!(true))
        }
    });
}
