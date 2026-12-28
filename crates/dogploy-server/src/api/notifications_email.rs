//! Port of upstream `notification` tRPC router — SMTP email subset (7/40 procedures).
//!
//! Procedures ported:
//! - `notification.all`
//! - `notification.one`
//! - `notification.remove`
//! - `notification.getEmailProviders`
//! - `notification.createEmail`
//! - `notification.updateEmail`
//! - `notification.testEmailConnection`
//!
//! The remaining 33 non-email notification provider procedures remain unregistered
//! (`501 NOT_IMPLEMENTED`) until Phase 3.
//!
//! Security invariants:
//! - `email.password` is encrypted with `FieldCipher` (`enc:v1:`) on write and is
//!   NEVER selected or returned on any read or mutation response.
//! - Non-email provider tables are never joined on reads so no third-party secrets
//!   can leak.
//! - `smtpServer` is validated against SSRF rules (reusing [`crate::api::git_http::validate_outbound_url`])
//!   on `createEmail`, `updateEmail`, and `testEmailConnection`.
//! - CRLF (`\r`, `\n`) and NUL (`\0`) characters are rejected in `name`, `username`,
//!   `smtpServer`, `fromAddress`, every `toAddresses` entry, and email subject/headers.
//! - Cross-org lookups/mutations return `NOT_FOUND`.
//! - `createEmail`, `updateEmail`, and `remove` enforce `require_sensitive_verification`.
//! - No DB transaction is held across SMTP network I/O.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use lettre::message::{header::ContentType, Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, naive_to_iso,
    parse_input, require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::validate_outbound_url;

const SMTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationIdInput {
    notification_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateEmailInput {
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
    smtp_server: String,
    smtp_port: i32,
    username: String,
    password: String,
    from_address: String,
    to_addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateEmailInput {
    notification_id: String,
    email_id: String,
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
    smtp_server: Option<String>,
    smtp_port: Option<i32>,
    username: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    password: Option<Option<String>>,
    from_address: Option<String>,
    to_addresses: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestEmailConnectionInput {
    smtp_server: String,
    smtp_port: i32,
    username: String,
    password: String,
    from_address: String,
    to_addresses: Vec<String>,
}

pub(super) fn reject_header_control_chars(field: &str, value: &str) -> Result<(), TrpcError> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0') {
        return Err(TrpcError::bad_request(format!(
            "{field} must not contain CR, LF, or NUL characters"
        )));
    }
    Ok(())
}

pub(super) fn validate_non_empty_field(field: &str, value: &str) -> Result<String, TrpcError> {
    reject_header_control_chars(field, value)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request(format!("{field} is required")));
    }
    Ok(trimmed.to_owned())
}

fn parse_mailbox(field: &str, raw: &str) -> Result<Mailbox, TrpcError> {
    reject_header_control_chars(field, raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request(format!("{field} is required")));
    }
    let mailbox: Mailbox = trimmed
        .parse()
        .map_err(|_| TrpcError::bad_request(format!("Invalid email address in {field}")))?;
    Ok(mailbox)
}

fn validate_port(port: i32) -> Result<u16, TrpcError> {
    u16::try_from(port)
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| TrpcError::bad_request("smtpPort must be between 1 and 65535"))
}

async fn validate_smtp_target(raw_host: &str, port: u16) -> Result<String, TrpcError> {
    reject_header_control_chars("smtpServer", raw_host)?;
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("smtpServer is required"));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TrpcError::bad_request("Invalid smtpServer hostname"));
    }
    if trimmed.contains("://")
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(TrpcError::bad_request("Invalid smtpServer hostname"));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(trimmed);
    let url_host = if unbracketed.contains(':') {
        format!("[{unbracketed}]")
    } else {
        unbracketed.to_owned()
    };

    let synthetic_url = format!("http://{url_host}:{port}");
    validate_outbound_url(&synthetic_url, true)
        .await
        .map_err(|_| TrpcError::bad_request("SMTP server target is blocked or invalid"))?;

    Ok(unbracketed.to_owned())
}

pub(super) fn validate_addresses(from_raw: &str, to_raw: &[String]) -> Result<(String, Vec<String>), TrpcError> {
    let _ = parse_mailbox("fromAddress", from_raw)?;
    let from = from_raw.trim().to_owned();

    if to_raw.is_empty() {
        return Err(TrpcError::bad_request(
            "toAddresses must contain at least one email address",
        ));
    }

    let mut to_list = Vec::with_capacity(to_raw.len());
    for addr in to_raw {
        let _ = parse_mailbox("toAddresses", addr)?;
        to_list.push(addr.trim().to_owned());
    }

    Ok((from, to_list))
}

pub(super) async fn validate_project_ids(
    services: &AppServices,
    org_id: &str,
    project_ids: &[String],
    existing_project_ids: Option<&[String]>,
) -> Result<Vec<String>, TrpcError> {
    if project_ids.is_empty() {
        return Err(TrpcError::bad_request(
            "projectIds must contain at least one project ID",
        ));
    }
    if project_ids.iter().any(|id| id.trim().is_empty()) {
        return Err(TrpcError::bad_request("projectIds must not contain empty IDs"));
    }

    let org_project_ids: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT "projectId"
        FROM "project"
        WHERE "organizationId" = $1 AND "projectId" = ANY($2)
        "#,
    )
    .bind(org_id)
    .bind(project_ids)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mut allowed: HashSet<&str> = org_project_ids.iter().map(String::as_str).collect();
    if let Some(existing) = existing_project_ids {
        for id in existing {
            allowed.insert(id.as_str());
        }
    }

    let valid: Vec<String> = project_ids
        .iter()
        .filter(|id| allowed.contains(id.as_str()))
        .cloned()
        .collect();

    if valid.is_empty() {
        return Err(TrpcError::bad_request(
            "None of the selected projects exist in this organization",
        ));
    }

    Ok(valid)
}

/// Serializes a joined `notification` + `email` row without ever including `email.password`.
fn notification_row_to_json(row: &PgRow) -> Value {
    let email_id: Option<String> = row.get("emailId");
    let email_smtp_server: Option<String> = row.get("email_smtpServer");
    let email_obj = match (email_id.as_ref(), email_smtp_server) {
        (Some(eid), Some(smtp_server)) => json!({
            "emailId": eid,
            "smtpServer": smtp_server,
            "smtpPort": row.get::<Option<i32>, _>("email_smtpPort"),
            "username": row.get::<Option<String>, _>("email_username"),
            "fromAddress": row.get::<Option<String>, _>("email_fromAddress"),
            "toAddresses": row.get::<Option<Vec<String>>, _>("email_toAddress"),
        }),
        _ => Value::Null,
    };

    json!({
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
        "emailId": email_id,
        "resendId": row.get::<Option<String>, _>("resendId"),
        "gotifyId": row.get::<Option<String>, _>("gotifyId"),
        "ntfyId": row.get::<Option<String>, _>("ntfyId"),
        "mattermostId": row.get::<Option<String>, _>("mattermostId"),
        "customId": row.get::<Option<String>, _>("customId"),
        "larkId": row.get::<Option<String>, _>("larkId"),
        "pushoverId": row.get::<Option<String>, _>("pushoverId"),
        "teamsId": row.get::<Option<String>, _>("teamsId"),
        "organizationId": row.get::<String, _>("organizationId"),
        "email": email_obj,
    })
}

const SELECT_NOTIFICATION_WITH_EMAIL: &str = r#"
    SELECT
        n."notificationId",
        n."name",
        n."appDeploy",
        n."appBuildError",
        n."databaseBackup",
        n."volumeBackup",
        n."dokployRestart",
        n."dokployBackup",
        n."dockerCleanup",
        n."serverThreshold",
        n."projectIds",
        n."notificationType"::text AS "notificationType",
        n."createdAt",
        n."slackId",
        n."telegramId",
        n."discordId",
        n."emailId",
        n."resendId",
        n."gotifyId",
        n."ntfyId",
        n."mattermostId",
        n."customId",
        n."larkId",
        n."pushoverId",
        n."teamsId",
        n."organizationId",
        e."smtpServer" AS "email_smtpServer",
        e."smtpPort" AS "email_smtpPort",
        e."username" AS "email_username",
        e."fromAddress" AS "email_fromAddress",
        e."toAddress" AS "email_toAddress"
    FROM "notification" n
    LEFT JOIN "email" e ON e."emailId" = n."emailId"
"#;

async fn fetch_notification_json(
    services: &AppServices,
    notification_id: &str,
    org_id: &str,
) -> Result<Value, TrpcError> {
    let query = format!(
        "{SELECT_NOTIFICATION_WITH_EMAIL} WHERE n.\"notificationId\" = $1 AND n.\"organizationId\" = $2 LIMIT 1"
    );
    let row = sqlx::query(&query)
        .bind(notification_id)
        .bind(org_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"))?;
    Ok(notification_row_to_json(&row))
}

struct SmtpTestParams<'a> {
    smtp_server: &'a str,
    smtp_port: u16,
    username: &'a str,
    password: &'a str,
    from_address: &'a str,
    to_addresses: &'a [String],
    subject: &'a str,
    html_body: &'a str,
}

async fn send_test_email(params: SmtpTestParams<'_>) -> Result<(), TrpcError> {
    let SmtpTestParams {
        smtp_server,
        smtp_port,
        username,
        password,
        from_address,
        to_addresses,
        subject,
        html_body,
    } = params;
    reject_header_control_chars("subject", subject)?;
    let from_mb = parse_mailbox("fromAddress", from_address)?;

    let mut builder = Message::builder()
        .from(from_mb)
        .subject(subject)
        .header(ContentType::TEXT_HTML);

    for addr in to_addresses {
        builder = builder.to(parse_mailbox("toAddresses", addr)?);
    }

    let message = builder
        .body(html_body.to_owned())
        .map_err(|_| TrpcError::bad_request("Failed to build email message"))?;

    let mut transport_builder = match smtp_port {
        465 => {
            let tls = TlsParameters::new(smtp_server.to_owned())
                .map_err(|_| TrpcError::bad_request("Failed to initialize SMTP TLS"))?;
            AsyncSmtpTransport::<Tokio1Executor>::relay(smtp_server)
                .map_err(|_| TrpcError::bad_request("Invalid SMTP server configuration"))?
                .port(smtp_port)
                .tls(Tls::Wrapper(tls))
        }
        587 => {
            let tls = TlsParameters::new(smtp_server.to_owned())
                .map_err(|_| TrpcError::bad_request("Failed to initialize SMTP TLS"))?;
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(smtp_server)
                .map_err(|_| TrpcError::bad_request("Invalid SMTP server configuration"))?
                .port(smtp_port)
                .tls(Tls::Required(tls))
        }
        _ => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(smtp_server).port(smtp_port),
    };

    transport_builder = transport_builder.timeout(Some(SMTP_TIMEOUT));
    if !username.is_empty() && !password.is_empty() {
        transport_builder =
            transport_builder.credentials(Credentials::new(username.to_owned(), password.to_owned()));
    }

    let mailer = transport_builder.build();
    tokio::time::timeout(SMTP_TIMEOUT, mailer.send(message))
        .await
        .map_err(|_| TrpcError::bad_request("SMTP connection timed out"))?
        .map_err(|err| {
            tracing::warn!(error = %err, "SMTP test email failed");
            TrpcError::bad_request("Failed to send email notification")
        })?;

    Ok(())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // notification.all
    let s = Arc::clone(&services);
    router.register_query("notification.all", move |_input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "read")?;

            let query = format!(
                "{SELECT_NOTIFICATION_WITH_EMAIL} WHERE n.\"organizationId\" = $1 ORDER BY n.\"createdAt\" DESC"
            );
            let rows = sqlx::query(&query)
                .bind(&org_id)
                .fetch_all(&s.pool)
                .await
                .map_err(map_db_err)?;

            let out: Vec<Value> = rows.iter().map(notification_row_to_json).collect();
            Ok(Value::Array(out))
        }
    });

    // notification.one
    let s = Arc::clone(&services);
    router.register_query("notification.one", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "read")?;

            let req: NotificationIdInput = parse_input(input)?;
            fetch_notification_json(&s, &req.notification_id, &org_id).await
        }
    });

    // notification.getEmailProviders
    let s = Arc::clone(&services);
    router.register_query("notification.getEmailProviders", move |_input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "read")?;

            let query = format!(
                "{SELECT_NOTIFICATION_WITH_EMAIL} WHERE n.\"organizationId\" = $1 ORDER BY n.\"createdAt\" DESC"
            );
            let rows = sqlx::query(&query)
                .bind(&org_id)
                .fetch_all(&s.pool)
                .await
                .map_err(map_db_err)?;

            let out: Vec<Value> = rows
                .iter()
                .map(|row| {
                    let mut val = notification_row_to_json(row);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("resend".to_owned(), Value::Null);
                    }
                    val
                })
                .collect();
            Ok(Value::Array(out))
        }
    });

    // notification.createEmail
    let s = Arc::clone(&services);
    router.register_mutation("notification.createEmail", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: CreateEmailInput = parse_input(input)?;
            let name = validate_non_empty_field("name", &req.name)?;
            let username = validate_non_empty_field("username", &req.username)?;
            if req.password.is_empty() {
                return Err(TrpcError::bad_request("password is required"));
            }
            let port = validate_port(req.smtp_port)?;
            let smtp_server = validate_smtp_target(&req.smtp_server, port).await?;
            let (from_address, to_addresses) =
                validate_addresses(&req.from_address, &req.to_addresses)?;

            let project_ids = match req.project_ids.as_deref() {
                Some(ids) => Some(validate_project_ids(&s, &org_id, ids, None).await?),
                None => None,
            };

            let encrypted_password = s.cipher.encrypt(&req.password).map_err(|_| {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to encrypt SMTP password",
                )
            })?;

            let email_id = generate_id();
            let notification_id = generate_id();
            let created_at = naive_to_iso(Utc::now().naive_utc());

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;

            sqlx::query(
                r#"
                INSERT INTO "email" (
                    "emailId", "smtpServer", "smtpPort", "username", "password", "fromAddress", "toAddress"
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
            )
            .bind(&email_id)
            .bind(&smtp_server)
            .bind(i32::from(port))
            .bind(&username)
            .bind(&encrypted_password)
            .bind(&from_address)
            .bind(&to_addresses)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            sqlx::query(
                r#"
                INSERT INTO "notification" (
                    "notificationId", "name", "appDeploy", "appBuildError", "databaseBackup",
                    "volumeBackup", "dokployRestart", "dokployBackup", "dockerCleanup",
                    "serverThreshold", "projectIds", "notificationType", "createdAt",
                    "emailId", "organizationId"
                ) VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9,
                    $10, $11, 'email', $12,
                    $13, $14
                )
                "#,
            )
            .bind(&notification_id)
            .bind(&name)
            .bind(req.app_deploy)
            .bind(req.app_build_error)
            .bind(req.database_backup)
            .bind(req.volume_backup)
            .bind(req.dokploy_restart)
            .bind(req.dokploy_backup)
            .bind(req.docker_cleanup)
            .bind(req.server_threshold)
            .bind(&project_ids)
            .bind(&created_at)
            .bind(&email_id)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_json(&s, &notification_id, &org_id).await
        }
    });

    // notification.updateEmail
    let s = Arc::clone(&services);
    router.register_mutation("notification.updateEmail", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "update")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: UpdateEmailInput = parse_input(input)?;

            let existing = sqlx::query(
                r#"
                SELECT
                    n."notificationId",
                    n."emailId",
                    n."name",
                    n."appDeploy",
                    n."appBuildError",
                    n."databaseBackup",
                    n."volumeBackup",
                    n."dokployRestart",
                    n."dokployBackup",
                    n."dockerCleanup",
                    n."serverThreshold",
                    n."projectIds",
                    e."smtpServer",
                    e."smtpPort",
                    e."username",
                    e."password",
                    e."fromAddress",
                    e."toAddress"
                FROM "notification" n
                INNER JOIN "email" e ON e."emailId" = n."emailId"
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

            let existing_email_id: String = existing.get("emailId");
            if existing_email_id != req.email_id {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            let name = match req.name {
                Some(n) => validate_non_empty_field("name", &n)?,
                None => existing.get("name"),
            };
            let app_deploy = req.app_deploy.unwrap_or_else(|| existing.get("appDeploy"));
            let app_build_error = req
                .app_build_error
                .unwrap_or_else(|| existing.get("appBuildError"));
            let database_backup = req
                .database_backup
                .unwrap_or_else(|| existing.get("databaseBackup"));
            let dokploy_backup = req
                .dokploy_backup
                .unwrap_or_else(|| existing.get("dokployBackup"));
            let volume_backup = req
                .volume_backup
                .unwrap_or_else(|| existing.get("volumeBackup"));
            let dokploy_restart = req
                .dokploy_restart
                .unwrap_or_else(|| existing.get("dokployRestart"));
            let docker_cleanup = req
                .docker_cleanup
                .unwrap_or_else(|| existing.get("dockerCleanup"));
            let server_threshold = req
                .server_threshold
                .unwrap_or_else(|| existing.get("serverThreshold"));

            let existing_project_ids: Option<Vec<String>> = existing.get("projectIds");
            let project_ids = match req.project_ids {
                None => existing_project_ids,
                Some(None) => None,
                Some(Some(ids)) => Some(
                    validate_project_ids(&s, &org_id, &ids, existing_project_ids.as_deref())
                        .await?,
                ),
            };

            let port = validate_port(
                req.smtp_port
                    .unwrap_or_else(|| existing.get("smtpPort")),
            )?;
            let raw_smtp_server = req
                .smtp_server
                .unwrap_or_else(|| existing.get("smtpServer"));
            let smtp_server = validate_smtp_target(&raw_smtp_server, port).await?;

            let username = match req.username {
                Some(u) => validate_non_empty_field("username", &u)?,
                None => existing.get("username"),
            };

            let stored_password: String = match req.password {
                None => existing.get("password"),
                Some(None) => String::new(),
                Some(Some(new_pw)) if new_pw.is_empty() => String::new(),
                Some(Some(new_pw)) => s.cipher.encrypt(&new_pw).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to encrypt SMTP password",
                    )
                })?,
            };

            let raw_from = req
                .from_address
                .unwrap_or_else(|| existing.get("fromAddress"));
            let raw_to = req
                .to_addresses
                .unwrap_or_else(|| existing.get("toAddress"));
            let (from_address, to_addresses) = validate_addresses(&raw_from, &raw_to)?;

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;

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
            .bind(&name)
            .bind(app_deploy)
            .bind(app_build_error)
            .bind(database_backup)
            .bind(dokploy_backup)
            .bind(volume_backup)
            .bind(dokploy_restart)
            .bind(docker_cleanup)
            .bind(server_threshold)
            .bind(&project_ids)
            .bind(&req.notification_id)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            sqlx::query(
                r#"
                UPDATE "email"
                SET
                    "smtpServer" = $1,
                    "smtpPort" = $2,
                    "username" = $3,
                    "password" = $4,
                    "fromAddress" = $5,
                    "toAddress" = $6
                WHERE "emailId" = $7
                "#,
            )
            .bind(&smtp_server)
            .bind(i32::from(port))
            .bind(&username)
            .bind(&stored_password)
            .bind(&from_address)
            .bind(&to_addresses)
            .bind(&existing_email_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            tx.commit().await.map_err(map_db_err)?;

            fetch_notification_json(&s, &req.notification_id, &org_id).await
        }
    });

    // notification.remove
    let s = Arc::clone(&services);
    router.register_mutation("notification.remove", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "delete")?;
            require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                .await?;

            let req: NotificationIdInput = parse_input(input)?;
            let existing_json = fetch_notification_json(&s, &req.notification_id, &org_id).await?;
            let email_id = existing_json
                .get("emailId")
                .and_then(Value::as_str)
                .map(str::to_owned);

            let mut tx = s.pool.begin().await.map_err(map_db_err)?;

            let deleted = sqlx::query(
                r#"DELETE FROM "notification" WHERE "notificationId" = $1 AND "organizationId" = $2"#,
            )
            .bind(&req.notification_id)
            .bind(&org_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if deleted.rows_affected() == 0 {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Notification not found"));
            }

            if let Some(eid) = email_id {
                sqlx::query(r#"DELETE FROM "email" WHERE "emailId" = $1"#)
                    .bind(&eid)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
            }

            tx.commit().await.map_err(map_db_err)?;

            Ok(existing_json)
        }
    });

    // notification.testEmailConnection
    let s = Arc::clone(&services);
    router.register_mutation("notification.testEmailConnection", move |input, ctx| {
        let s = Arc::clone(&s);
        async move {
            let (_session, _org_id, perms) = require_org_ctx(&s, &ctx).await?;
            require_permission(&perms, "notification", "create")?;

            let req: TestEmailConnectionInput = parse_input(input)?;
            let port = validate_port(req.smtp_port)?;
            let smtp_server = validate_smtp_target(&req.smtp_server, port).await?;
            let username = validate_non_empty_field("username", &req.username)?;
            reject_header_control_chars("password", &req.password)?;
            let (from_address, to_addresses) =
                validate_addresses(&req.from_address, &req.to_addresses)?;

            send_test_email(SmtpTestParams {
                smtp_server: &smtp_server,
                smtp_port: port,
                username: &username,
                password: &req.password,
                from_address: &from_address,
                to_addresses: &to_addresses,
                subject: "Test Email",
                html_body: "<p>Hi, From Dokploy 👋</p>",
            })
            .await?;

            Ok(json!(true))
        }
    });
}
