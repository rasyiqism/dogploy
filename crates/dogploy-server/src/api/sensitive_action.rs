//! Port of upstream `sensitiveAction` tRPC router (3 procedures).

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::verify_password;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    is_api_key_request, is_sso_enforced, map_db_err, parse_input, require_sensitive_verification,
    require_session, AppServices,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyPasswordInput {
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. sensitiveAction.methods
    {
        let svc = Arc::clone(&services);
        router.register_query("sensitiveAction.methods", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let enforce_sso = is_sso_enforced(&svc.pool).await?;

                let accounts = sqlx::query(
                    r#"SELECT "provider_id", "password" FROM "account" WHERE "user_id" = $1"#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let has_password = accounts.iter().any(|a| {
                    a.get::<String, _>("provider_id") == "credential"
                        && a.get::<Option<String>, _>("password")
                            .is_some_and(|p| !p.is_empty())
                });

                let provider_ids: Vec<String> = accounts
                    .into_iter()
                    .map(|a| a.get::<String, _>("provider_id"))
                    .collect();

                let sso_provider_id: Option<String> = if provider_ids.is_empty() {
                    None
                } else {
                    sqlx::query_scalar(
                        r#"SELECT "provider_id" FROM "sso_provider" WHERE "provider_id" = ANY($1) LIMIT 1"#,
                    )
                    .bind(&provider_ids)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let has_passkey = if enforce_sso {
                    false
                } else {
                    sqlx::query_scalar::<_, bool>(
                        r#"SELECT EXISTS (SELECT 1 FROM "passkey" WHERE "user_id" = $1)"#,
                    )
                    .bind(&session.user_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let two_factor_enabled: bool = sqlx::query_scalar(
                    r#"SELECT COALESCE("two_factor_enabled", false) FROM "user" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .unwrap_or(false);

                Ok(json!({
                    "password": has_password && !enforce_sso,
                    "requiresTotp": two_factor_enabled,
                    "passkey": has_passkey,
                    "ssoProviderId": sso_provider_id,
                    "socialProviders": [],
                }))
            }
        });
    }

    // 2. sensitiveAction.verifyPassword
    {
        let svc = Arc::clone(&services);
        router.register_mutation("sensitiveAction.verifyPassword", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: VerifyPasswordInput = parse_input(input)?;
                if parsed.password.is_empty() {
                    return Err(TrpcError::bad_request("Password is required"));
                }

                if is_sso_enforced(&svc.pool).await? {
                    return Err(TrpcError::bad_request(
                        "SSO is enforced. Verify by signing in with SSO.",
                    ));
                }

                let stored_hash: Option<Option<String>> = sqlx::query_scalar(
                    r#"
                    SELECT "password" FROM "account"
                    WHERE "user_id" = $1 AND "provider_id" = 'credential'
                    LIMIT 1
                    "#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(Some(hash)) = stored_hash.filter(|h| h.as_deref().is_some_and(|s| !s.is_empty())) else {
                    return Err(TrpcError::bad_request("Your account has no password"));
                };

                if !svc.consume_verification_attempt(&session.user_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::TooManyRequests,
                        "Too many failed attempts. Try again in a few minutes.",
                    ));
                }

                let candidate = parsed.password;
                let password_ok =
                    tokio::task::spawn_blocking(move || verify_password(&candidate, &hash))
                        .await
                        .map_err(|_| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                "Password verification failed",
                            )
                        })?;

                if !password_ok {
                    return Err(TrpcError::bad_request("The password is incorrect"));
                }

                let two_factor_enabled: bool = sqlx::query_scalar(
                    r#"SELECT COALESCE("two_factor_enabled", false) FROM "user" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .unwrap_or(false);

                if two_factor_enabled {
                    // Fail closed: never bypass 2FA when TOTP verification is not yet ported.
                    if parsed.totp_code.as_deref().is_none_or(str::is_empty) {
                        return Err(TrpcError::bad_request(
                            "The authenticator code is required",
                        ));
                    }
                    return Err(TrpcError::bad_request(
                        "Two-factor verification is not yet supported for sensitive action re-verification",
                    ));
                }

                svc.reset_verification_attempts(&session.user_id);

                sqlx::query(
                    r#"UPDATE "session" SET "sensitive_verified_at" = $1 WHERE "id" = $2"#,
                )
                .bind(Utc::now().naive_utc())
                .bind(&session.session_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 3. sensitiveAction.ensureVerified
    {
        let svc = Arc::clone(&services);
        router.register_mutation("sensitiveAction.ensureVerified", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                Ok(Value::Bool(true))
            }
        });
    }
}
