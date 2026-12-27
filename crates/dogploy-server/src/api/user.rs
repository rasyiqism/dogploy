//! Port of the 10 core procedures from upstream `user` tRPC router.
//!
//! Unported `user.*` procedures are intentionally NOT registered so they return
//! `501 NOT_IMPLEMENTED` via the tRPC dispatcher.

use std::sync::Arc;

use chrono::{Duration, Utc};
use dogploy_auth::{
    hash_api_key, hash_password, is_admin_or_owner, load_member_permissions, verify_password,
    MemberPermissions,
};
use dogploy_trpc::{SuperValue, TrpcError, TrpcErrorCode, TrpcOutput, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, generate_random_secret, has_permission,
    is_api_key_request, is_sensitive_action_allowed, is_strong_password, is_valid_email,
    json_to_super, map_auth_err, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, require_session, resolve_instance_owner_id,
    resolve_oss_permissions, super_date, super_obj, super_opt_date, super_opt_str, AppServices,
    SENSITIVE_VERIFICATION_REQUIRED,
};

const API_KEY_NAME_MAX_LENGTH: usize = 32;
const MAX_API_KEY_EXPIRES_IN_SECS: i64 = 60 * 60 * 24 * 365 * 10;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserIdInput {
    user_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateUserInput {
    #[serde(default, deserialize_with = "deserialize_double_option")]
    image: Option<Option<String>>,
    #[serde(default)]
    allow_impersonation: Option<bool>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    current_password: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiKeyMetadataInput {
    organization_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateApiKeyInput {
    name: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    metadata: ApiKeyMetadataInput,
    #[serde(default)]
    access: Option<Value>,
    #[serde(default)]
    rate_limit_enabled: Option<bool>,
    #[serde(default)]
    rate_limit_time_window: Option<i32>,
    #[serde(default)]
    rate_limit_max: Option<i32>,
    #[serde(default)]
    remaining: Option<i32>,
    #[serde(default)]
    refill_amount: Option<i32>,
    #[serde(default)]
    refill_interval: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteApiKeyInput {
    api_key_id: String,
}

struct ApiKeyResourceScope {
    projects: Vec<String>,
    envs: Vec<String>,
    services: Vec<String>,
}

fn validate_api_key_access_resources(value: &Value) -> Result<ApiKeyResourceScope, TrpcError> {
    let parse_vec = |key: &str| -> Result<Vec<String>, TrpcError> {
        let arr = value
            .get(key)
            .and_then(Value::as_array)
            .ok_or_else(|| TrpcError::bad_request(format!("Invalid access.resources.{key}")))?;
        arr.iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| TrpcError::bad_request(format!("Invalid ID in {key}")))
            })
            .collect()
    };
    Ok(ApiKeyResourceScope {
        projects: parse_vec("accessedProjects")?,
        envs: parse_vec("accessedEnvironments")?,
        services: parse_vec("accessedServices")?,
    })
}

async fn validate_api_key_access(
    services: &AppServices,
    perms: &MemberPermissions,
    access: &Value,
) -> Result<(), TrpcError> {
    let access_type = access
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| TrpcError::bad_request("Invalid access.type"))?;

    match access_type {
        "role" => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "Custom roles on API keys require an enterprise license and an owner or admin",
            ));
        }
        "readOnly" | "custom" => {}
        _ => return Err(TrpcError::bad_request("Unsupported API key access type")),
    }

    let Some(resources) = access.get("resources") else {
        return Ok(());
    };
    if resources.is_null() {
        return Ok(());
    }

    let scope = validate_api_key_access_resources(resources)?;
    let (projects, envs, services_list) = (scope.projects, scope.envs, scope.services);
    let privileged = is_admin_or_owner(perms);

    if !projects.is_empty() {
        let valid_count: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*) FROM "project"
            WHERE "projectId" = ANY($1) AND "organizationId" = $2
            "#,
        )
        .bind(&projects)
        .bind(&perms.organization_id)
        .fetch_one(&services.pool)
        .await
        .map_err(map_db_err)?;
        if valid_count != projects.len() as i64 {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to some of the selected resources",
            ));
        }
        if !privileged
            && !projects
                .iter()
                .all(|id| perms.accessed_projects.iter().any(|p| p == id))
        {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to some of the selected resources",
            ));
        }
    }

    if !envs.is_empty() {
        let valid_count: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*)
            FROM "environment" e
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE e."environmentId" = ANY($1) AND p."organizationId" = $2
            "#,
        )
        .bind(&envs)
        .bind(&perms.organization_id)
        .fetch_one(&services.pool)
        .await
        .map_err(map_db_err)?;
        if valid_count != envs.len() as i64 {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to some of the selected resources",
            ));
        }
        if !privileged
            && !envs
                .iter()
                .all(|id| perms.accessed_environments.iter().any(|e| e == id))
        {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to some of the selected resources",
            ));
        }
    }

    if !services_list.is_empty()
        && !privileged
        && !services_list
            .iter()
            .all(|id| perms.accessed_services.iter().any(|s| s == id))
    {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to some of the selected resources",
        ));
    }

    Ok(())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. user.get
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("user.get", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let org_id = session.active_organization_id.unwrap_or_default();

                let row = sqlx::query(
                    r#"
                    SELECT
                        m."id" AS member_id,
                        m."organization_id" AS member_org_id,
                        m."user_id" AS member_user_id,
                        m."role" AS member_role,
                        m."created_at" AS member_created_at,
                        m."team_id" AS member_team_id,
                        m."is_default" AS member_is_default,
                        m."canCreateProjects",
                        m."canAccessToSSHKeys",
                        m."canCreateServices",
                        m."canDeleteProjects",
                        m."canDeleteServices",
                        m."canAccessToDocker",
                        m."canAccessToAPI",
                        m."canAccessToGitProviders",
                        m."canAccessToTraefikFiles",
                        m."canCreateEnvironments",
                        m."canDeleteEnvironments",
                        m."accessedGitProviders",
                        m."accessedServers",
                        u."id" AS u_id,
                        u."firstName" AS u_first_name,
                        u."lastName" AS u_last_name,
                        u."email" AS u_email,
                        u."image" AS u_image,
                        u."allowImpersonation" AS u_allow_impersonation,
                        COALESCE(u."two_factor_enabled", false) AS u_two_factor_enabled,
                        u."stripeCustomerId" AS u_stripe_customer_id,
                        u."stripeSubscriptionId" AS u_stripe_subscription_id,
                        u."serversQuantity" AS u_servers_quantity,
                        u."isEnterpriseCloud" AS u_is_enterprise_cloud,
                        u."sendInvoiceNotifications" AS u_send_invoice_notifications
                    FROM "member" m
                    INNER JOIN "user" u ON u."id" = m."user_id"
                    WHERE m."user_id" = $1 AND m."organization_id" = $2
                    ORDER BY m."is_default" DESC, m."created_at" DESC
                    LIMIT 1
                    "#,
                )
                .bind(&session.user_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Ok(TrpcOutput::Json(Value::Null));
                };

                let key_rows = sqlx::query(
                    r#"
                    SELECT "id", "name", "prefix", "enabled", "expires_at", "created_at", "access"
                    FROM "apikey"
                    WHERE "reference_id" = $1
                    ORDER BY "created_at" DESC
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let api_keys: Vec<SuperValue> = key_rows
                    .into_iter()
                    .map(|k| {
                        let access_val: Option<Value> = k.get("access");
                        super_obj(vec![
                            ("id", SuperValue::String(k.get("id"))),
                            ("name", super_opt_str(k.get("name"))),
                            ("prefix", super_opt_str(k.get("prefix"))),
                            (
                                "enabled",
                                match k.get::<Option<bool>, _>("enabled") {
                                    Some(b) => SuperValue::Bool(b),
                                    None => SuperValue::Null,
                                },
                            ),
                            ("expiresAt", super_opt_date(k.get("expires_at"))),
                            ("createdAt", super_date(k.get("created_at"))),
                            (
                                "access",
                                access_val
                                    .as_ref()
                                    .map(json_to_super)
                                    .unwrap_or(SuperValue::Null),
                            ),
                        ])
                    })
                    .collect();

                let instance_owner_id = resolve_instance_owner_id(&svc.pool).await?;
                let is_instance_owner =
                    instance_owner_id.as_deref() == Some(session.user_id.as_str());

                let user_obj = super_obj(vec![
                    ("id", SuperValue::String(row.get("u_id"))),
                    ("firstName", SuperValue::String(row.get("u_first_name"))),
                    ("lastName", SuperValue::String(row.get("u_last_name"))),
                    ("email", SuperValue::String(row.get("u_email"))),
                    ("image", super_opt_str(row.get("u_image"))),
                    (
                        "allowImpersonation",
                        SuperValue::Bool(row.get("u_allow_impersonation")),
                    ),
                    (
                        "twoFactorEnabled",
                        SuperValue::Bool(row.get("u_two_factor_enabled")),
                    ),
                    (
                        "stripeCustomerId",
                        super_opt_str(row.get("u_stripe_customer_id")),
                    ),
                    (
                        "stripeSubscriptionId",
                        super_opt_str(row.get("u_stripe_subscription_id")),
                    ),
                    (
                        "serversQuantity",
                        SuperValue::Number(serde_json::Number::from(
                            row.get::<i32, _>("u_servers_quantity"),
                        )),
                    ),
                    (
                        "isEnterpriseCloud",
                        SuperValue::Bool(row.get("u_is_enterprise_cloud")),
                    ),
                    (
                        "sendInvoiceNotifications",
                        SuperValue::Bool(row.get("u_send_invoice_notifications")),
                    ),
                    ("apiKeys", SuperValue::Array(api_keys)),
                ]);

                let out = super_obj(vec![
                    ("id", SuperValue::String(row.get("member_id"))),
                    (
                        "organizationId",
                        SuperValue::String(row.get("member_org_id")),
                    ),
                    ("userId", SuperValue::String(row.get("member_user_id"))),
                    ("role", SuperValue::String(row.get("member_role"))),
                    ("createdAt", super_date(row.get("member_created_at"))),
                    ("teamId", super_opt_str(row.get("member_team_id"))),
                    ("isDefault", SuperValue::Bool(row.get("member_is_default"))),
                    (
                        "canCreateProjects",
                        SuperValue::Bool(row.get("canCreateProjects")),
                    ),
                    (
                        "canAccessToSSHKeys",
                        SuperValue::Bool(row.get("canAccessToSSHKeys")),
                    ),
                    (
                        "canCreateServices",
                        SuperValue::Bool(row.get("canCreateServices")),
                    ),
                    (
                        "canDeleteProjects",
                        SuperValue::Bool(row.get("canDeleteProjects")),
                    ),
                    (
                        "canDeleteServices",
                        SuperValue::Bool(row.get("canDeleteServices")),
                    ),
                    (
                        "canAccessToDocker",
                        SuperValue::Bool(row.get("canAccessToDocker")),
                    ),
                    (
                        "canAccessToAPI",
                        SuperValue::Bool(row.get("canAccessToAPI")),
                    ),
                    (
                        "canAccessToGitProviders",
                        SuperValue::Bool(row.get("canAccessToGitProviders")),
                    ),
                    (
                        "canAccessToTraefikFiles",
                        SuperValue::Bool(row.get("canAccessToTraefikFiles")),
                    ),
                    (
                        "canCreateEnvironments",
                        SuperValue::Bool(row.get("canCreateEnvironments")),
                    ),
                    (
                        "canDeleteEnvironments",
                        SuperValue::Bool(row.get("canDeleteEnvironments")),
                    ),
                    (
                        "accessedGitProviders",
                        SuperValue::Array(
                            row.get::<Vec<String>, _>("accessedGitProviders")
                                .into_iter()
                                .map(SuperValue::String)
                                .collect(),
                        ),
                    ),
                    (
                        "accessedServers",
                        SuperValue::Array(
                            row.get::<Vec<String>, _>("accessedServers")
                                .into_iter()
                                .map(SuperValue::String)
                                .collect(),
                        ),
                    ),
                    ("user", user_obj),
                    ("isInstanceOwner", SuperValue::Bool(is_instance_owner)),
                    ("signInBlock", SuperValue::Null),
                ]);

                Ok(TrpcOutput::Super(out))
            }
        });
    }

    // 2. user.getPermissions
    {
        let svc = Arc::clone(&services);
        router.register_query("user.getPermissions", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                Ok(resolve_oss_permissions(&perms))
            }
        });
    }

    // 3. user.checkUserOrganizations
    {
        let svc = Arc::clone(&services);
        router.register_query("user.checkUserOrganizations", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: UserIdInput = parse_input(input)?;

                if parsed.user_id != session.user_id {
                    let (_s, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                    let target_member: bool = sqlx::query_scalar(
                        r#"
                        SELECT EXISTS (
                            SELECT 1 FROM "member"
                            WHERE "user_id" = $1 AND "organization_id" = $2
                        )
                        "#,
                    )
                    .bind(&parsed.user_id)
                    .bind(&org_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                    if !target_member {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "User is not a member of your active organization",
                        ));
                    }

                    if !is_admin_or_owner(&perms) {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "Only admins and owners can check other users' organizations",
                        ));
                    }
                }

                let count: i64 = sqlx::query_scalar(
                    r#"SELECT count(*) FROM "member" WHERE "user_id" = $1"#,
                )
                .bind(&parsed.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!(count))
            }
        });
    }

    // 4. user.all
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("user.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "read")?;

                let rows = sqlx::query(
                    r#"
                    SELECT
                        m."id" AS member_id,
                        m."organization_id",
                        m."user_id",
                        m."role",
                        m."created_at",
                        m."team_id",
                        m."is_default",
                        u."id" AS u_id,
                        u."firstName",
                        u."lastName",
                        u."email",
                        u."image",
                        u."banned",
                        COALESCE(u."two_factor_enabled", false) AS two_factor_enabled
                    FROM "member" m
                    INNER JOIN "user" u ON u."id" = m."user_id"
                    WHERE m."organization_id" = $1
                    ORDER BY m."created_at" ASC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<SuperValue> = rows
                    .into_iter()
                    .map(|r| {
                        let banned: Option<bool> = r.get("banned");
                        super_obj(vec![
                            ("id", SuperValue::String(r.get("member_id"))),
                            (
                                "organizationId",
                                SuperValue::String(r.get("organization_id")),
                            ),
                            ("userId", SuperValue::String(r.get("user_id"))),
                            ("role", SuperValue::String(r.get("role"))),
                            ("createdAt", super_date(r.get("created_at"))),
                            ("teamId", super_opt_str(r.get("team_id"))),
                            ("isDefault", SuperValue::Bool(r.get("is_default"))),
                            (
                                "user",
                                super_obj(vec![
                                    ("id", SuperValue::String(r.get("u_id"))),
                                    ("firstName", SuperValue::String(r.get("firstName"))),
                                    ("lastName", SuperValue::String(r.get("lastName"))),
                                    ("email", SuperValue::String(r.get("email"))),
                                    ("image", super_opt_str(r.get("image"))),
                                    (
                                        "banned",
                                        match banned {
                                            Some(b) => SuperValue::Bool(b),
                                            None => SuperValue::Null,
                                        },
                                    ),
                                    (
                                        "twoFactorEnabled",
                                        SuperValue::Bool(r.get("two_factor_enabled")),
                                    ),
                                ]),
                            ),
                        ])
                    })
                    .collect();

                Ok(TrpcOutput::Super(SuperValue::Array(out)))
            }
        });
    }

    // 5. user.one
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("user.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UserIdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"
                    SELECT
                        m."id" AS member_id,
                        m."organization_id",
                        m."user_id",
                        m."role",
                        m."created_at",
                        m."team_id",
                        m."is_default",
                        u."id" AS u_id,
                        u."firstName",
                        u."lastName",
                        u."email",
                        u."image"
                    FROM "member" m
                    INNER JOIN "user" u ON u."id" = m."user_id"
                    WHERE m."user_id" = $1 AND m."organization_id" = $2
                    ORDER BY m."is_default" DESC, m."created_at" DESC
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.user_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(r) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "User not found in this organization",
                    ));
                };

                let target_user_id: String = r.get("user_id");
                if target_user_id != session.user_id
                    && !is_admin_or_owner(&perms)
                    && !has_permission(&perms, "member", "update")
                {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access this user",
                    ));
                }

                let out = super_obj(vec![
                    ("id", SuperValue::String(r.get("member_id"))),
                    (
                        "organizationId",
                        SuperValue::String(r.get("organization_id")),
                    ),
                    ("userId", SuperValue::String(target_user_id)),
                    ("role", SuperValue::String(r.get("role"))),
                    ("createdAt", super_date(r.get("created_at"))),
                    ("teamId", super_opt_str(r.get("team_id"))),
                    ("isDefault", SuperValue::Bool(r.get("is_default"))),
                    (
                        "user",
                        super_obj(vec![
                            ("id", SuperValue::String(r.get("u_id"))),
                            ("firstName", SuperValue::String(r.get("firstName"))),
                            ("lastName", SuperValue::String(r.get("lastName"))),
                            ("email", SuperValue::String(r.get("email"))),
                            ("image", super_opt_str(r.get("image"))),
                        ]),
                    ),
                ]);

                Ok(TrpcOutput::Super(out))
            }
        });
    }

    // 6. user.hasPassword
    {
        let svc = Arc::clone(&services);
        router.register_query("user.hasPassword", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let has_pw: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (
                        SELECT 1 FROM "account"
                        WHERE "user_id" = $1
                          AND "provider_id" = 'credential'
                          AND "password" IS NOT NULL
                          AND "password" <> ''
                    )
                    "#,
                )
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                Ok(Value::Bool(has_pw))
            }
        });
    }

    // 7. user.haveRootAccess
    {
        router.register_query("user.haveRootAccess", move |_input, ctx| async move {
            let _session = require_session(&ctx)?;
            // Self-hosted OSS mode never grants cloud root access.
            Ok(Value::Bool(false))
        });
    }

    // 8. user.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: UpdateUserInput = parse_input(input)?;

                let normalized_email = if let Some(ref raw_email) = parsed.email {
                    let trimmed = raw_email.trim().to_owned();
                    if !is_valid_email(&trimmed) {
                        return Err(TrpcError::bad_request("Please enter a valid email address"));
                    }
                    Some(trimmed)
                } else {
                    None
                };

                let is_email_change = normalized_email
                    .as_deref()
                    .is_some_and(|e| e != session.email);
                if is_email_change {
                    if !is_sensitive_action_allowed(
                        &svc,
                        &session.session_id,
                        is_api_key_request(&ctx),
                    )
                    .await?
                    {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            SENSITIVE_VERIFICATION_REQUIRED,
                        ));
                    }

                    if let Some(ref new_email) = normalized_email {
                        let pending_inv: bool = sqlx::query_scalar(
                            r#"
                            SELECT EXISTS (
                                SELECT 1 FROM "invitation"
                                WHERE lower("email") = lower($1)
                                  AND "status" = 'pending'
                                  AND "expires_at" > $2
                            )
                            "#,
                        )
                        .bind(new_email)
                        .bind(Utc::now().naive_utc())
                        .fetch_one(&svc.pool)
                        .await
                        .map_err(map_db_err)?;

                        if pending_inv {
                            return Err(TrpcError::bad_request("This email address can't be used"));
                        }
                    }
                }

                if parsed.password.is_some() || parsed.current_password.is_some() {
                    let current_pw = parsed.current_password.clone().unwrap_or_default();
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

                    let Some(Some(hash)) = stored_hash else {
                        return Err(TrpcError::bad_request("Current password is incorrect"));
                    };

                    let ok = tokio::task::spawn_blocking(move || verify_password(&current_pw, &hash))
                        .await
                        .map_err(|_| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                "Password verification failed",
                            )
                        })?;
                    if !ok {
                        return Err(TrpcError::bad_request("Current password is incorrect"));
                    }

                    let Some(new_pw) = parsed.password.clone() else {
                        return Err(TrpcError::bad_request("New password is required"));
                    };
                    if !is_strong_password(&new_pw) {
                        return Err(TrpcError::bad_request(
                            "Password must be at least 8 characters and include an uppercase letter, a lowercase letter, a number and a special character",
                        ));
                    }

                    let new_hash = tokio::task::spawn_blocking(move || hash_password(&new_pw))
                        .await
                        .map_err(|_| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                "Password hashing failed",
                            )
                        })?
                        .map_err(map_auth_err)?;

                    let now = Utc::now().naive_utc();
                    let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                    sqlx::query(
                        r#"
                        UPDATE "account"
                        SET "password" = $1, "updated_at" = $2
                        WHERE "user_id" = $3 AND "provider_id" = 'credential'
                        "#,
                    )
                    .bind(&new_hash)
                    .bind(now)
                    .bind(&session.user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    sqlx::query(
                        r#"DELETE FROM "session" WHERE "user_id" = $1 AND "id" <> $2"#,
                    )
                    .bind(&session.user_id)
                    .bind(&session.session_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                    tx.commit().await.map_err(map_db_err)?;
                }

                let update_image = parsed.image.is_some();
                let image_val = parsed.image.flatten();
                let now = Utc::now().naive_utc();

                let row = sqlx::query(
                    r#"
                    UPDATE "user"
                    SET
                        "image" = CASE WHEN $1 THEN $2 ELSE "image" END,
                        "allowImpersonation" = COALESCE($3, "allowImpersonation"),
                        "email" = COALESCE($4, "email"),
                        "firstName" = COALESCE($5, "firstName"),
                        "lastName" = COALESCE($6, "lastName"),
                        "updated_at" = $7
                    WHERE "id" = $8
                    RETURNING
                        "id", "firstName", "lastName", "email", "email_verified",
                        "image", "role", "allowImpersonation",
                        COALESCE("two_factor_enabled", false) AS two_factor_enabled
                    "#,
                )
                .bind(update_image)
                .bind(image_val)
                .bind(parsed.allow_impersonation)
                .bind(normalized_email)
                .bind(parsed.first_name)
                .bind(parsed.last_name)
                .bind(now)
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(|err| {
                    if let sqlx::Error::Database(ref db_err) = err {
                        if db_err.code().as_deref() == Some("23505") {
                            return TrpcError::bad_request("Email is already in use");
                        }
                    }
                    map_db_err(err)
                })?;

                Ok(json!({
                    "id": row.get::<String, _>("id"),
                    "firstName": row.get::<String, _>("firstName"),
                    "lastName": row.get::<String, _>("lastName"),
                    "email": row.get::<String, _>("email"),
                    "emailVerified": row.get::<bool, _>("email_verified"),
                    "image": row.get::<Option<String>, _>("image"),
                    "role": row.get::<String, _>("role"),
                    "allowImpersonation": row.get::<bool, _>("allowImpersonation"),
                    "twoFactorEnabled": row.get::<bool, _>("two_factor_enabled"),
                }))
            }
        });
    }

    // 9. user.createApiKey
    {
        let svc = Arc::clone(&services);
        router.register_mutation_typed("user.createApiKey", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: CreateApiKeyInput = parse_input(input)?;

                let name_len = parsed.name.chars().count();
                if name_len == 0 {
                    return Err(TrpcError::bad_request("Name is required"));
                }
                if name_len > API_KEY_NAME_MAX_LENGTH {
                    return Err(TrpcError::bad_request(format!(
                        "Name must be at most {API_KEY_NAME_MAX_LENGTH} characters"
                    )));
                }

                if parsed.metadata.organization_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("organizationId is required"));
                }

                let target_perms = load_member_permissions(
                    &svc.pool,
                    &session.user_id,
                    &parsed.metadata.organization_id,
                )
                .await
                .map_err(map_auth_err)?
                .ok_or_else(|| {
                    TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not a member of this organization",
                    )
                })?;

                require_permission(&target_perms, "api", "read")?;

                if let Some(ref access) = parsed.access {
                    validate_api_key_access(&svc, &target_perms, access).await?;
                }

                if let Some(secs) = parsed.expires_in {
                    if secs <= 0 || secs > MAX_API_KEY_EXPIRES_IN_SECS {
                        return Err(TrpcError::bad_request("Invalid API key expiration duration"));
                    }
                }

                let prefix = parsed.prefix.clone().unwrap_or_default();
                let raw_key = format!("{prefix}{}", generate_random_secret(48));
                let key_hash = hash_api_key(&raw_key);
                let start: String = raw_key.chars().take(6).collect();
                let key_id = generate_id();
                let now = Utc::now().naive_utc();
                let expires_at = parsed
                    .expires_in
                    .map(|secs| now + Duration::seconds(secs));
                let metadata_json =
                    json!({ "organizationId": parsed.metadata.organization_id }).to_string();

                let row = sqlx::query(
                    r#"
                    INSERT INTO "apikey" (
                        "id", "name", "start", "prefix", "key", "config_id",
                        "reference_id", "refill_interval", "refill_amount", "enabled",
                        "rate_limit_enabled", "rate_limit_time_window", "rate_limit_max",
                        "request_count", "remaining", "expires_at", "created_at", "updated_at",
                        "metadata", "access"
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, 'default',
                        $6, $7, $8, true,
                        $9, $10, $11,
                        0, $12, $13, $14, $14,
                        $15, $16
                    )
                    RETURNING
                        "id", "name", "start", "prefix", "enabled", "expires_at",
                        "created_at", "updated_at", "metadata", "access"
                    "#,
                )
                .bind(&key_id)
                .bind(&parsed.name)
                .bind(&start)
                .bind(&parsed.prefix)
                .bind(&key_hash)
                .bind(&session.user_id)
                .bind(parsed.refill_interval)
                .bind(parsed.refill_amount)
                .bind(parsed.rate_limit_enabled)
                .bind(parsed.rate_limit_time_window)
                .bind(parsed.rate_limit_max)
                .bind(parsed.remaining)
                .bind(expires_at)
                .bind(now)
                .bind(&metadata_json)
                .bind(&parsed.access)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let access_val: Option<Value> = row.get("access");
                Ok(TrpcOutput::Super(super_obj(vec![
                    ("id", SuperValue::String(row.get("id"))),
                    ("name", super_opt_str(row.get("name"))),
                    ("start", super_opt_str(row.get("start"))),
                    ("prefix", super_opt_str(row.get("prefix"))),
                    // Plaintext key is returned once on creation and never stored.
                    ("key", SuperValue::String(raw_key)),
                    ("enabled", SuperValue::Bool(row.get::<Option<bool>, _>("enabled").unwrap_or(true))),
                    ("expiresAt", super_opt_date(row.get("expires_at"))),
                    ("createdAt", super_date(row.get("created_at"))),
                    ("updatedAt", super_date(row.get("updated_at"))),
                    ("metadata", super_opt_str(row.get("metadata"))),
                    (
                        "access",
                        access_val
                            .as_ref()
                            .map(json_to_super)
                            .unwrap_or(SuperValue::Null),
                    ),
                ])))
            }
        });
    }

    // 10. user.deleteApiKey
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.deleteApiKey", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: DeleteApiKeyInput = parse_input(input)?;

                let ref_id: Option<String> = sqlx::query_scalar(
                    r#"SELECT "reference_id" FROM "apikey" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&parsed.api_key_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(ref_id) = ref_id else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "API key not found"));
                };

                if ref_id != session.user_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to delete this API key",
                    ));
                }

                sqlx::query(
                    r#"DELETE FROM "apikey" WHERE "id" = $1 AND "reference_id" = $2"#,
                )
                .bind(&parsed.api_key_id)
                .bind(&session.user_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }
}
