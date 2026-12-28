//! Port of all 32 self-hosted procedures from upstream `user` tRPC router.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{Duration, NaiveDateTime, Utc};
use dogploy_auth::{
    hash_api_key, hash_password, is_admin_or_owner, load_member_permissions, verify_password,
    MemberPermissions, MAX_PASSWORD_BYTES,
};
use dogploy_trpc::{SuperValue, TrpcError, TrpcErrorCode, TrpcOutput, TrpcRouter};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
const ACCOUNT_DELETION_CODE_TTL_MINUTES: i64 = 15;
const ACCOUNT_DELETION_IDENTIFIER_PREFIX: &str = "account-deletion:";

fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

fn hash_deletion_code(code: &str) -> String {
    hex::encode(Sha256::digest(code.trim().as_bytes()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn generate_deletion_code() -> String {
    let mut bytes = [0u8; 4];
    OsRng.fill_bytes(&mut bytes);
    let num = u32::from_be_bytes(bytes) % 1_000_000;
    format!("{num:06}")
}

async fn transfer_git_providers_to_org_owners(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
) -> Result<(), TrpcError> {
    let org_ids: Vec<String> = sqlx::query_scalar(
        r#"SELECT DISTINCT "organizationId" FROM "git_provider" WHERE "userId" = $1"#,
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    for org_id in org_ids {
        let owner_id: Option<String> = sqlx::query_scalar(
            r#"SELECT "owner_id" FROM "organization" WHERE "id" = $1 LIMIT 1"#,
        )
        .bind(&org_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?;

        if let Some(owner_id) = owner_id {
            if owner_id != user_id {
                sqlx::query(
                    r#"
                    UPDATE "git_provider"
                    SET "userId" = $1
                    WHERE "userId" = $2 AND "organizationId" = $3
                    "#,
                )
                .bind(&owner_id)
                .bind(user_id)
                .bind(&org_id)
                .execute(&mut **tx)
                .await
                .map_err(map_db_err)?;
            }
        }
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserIdInput {
    user_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionIdInput {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenInput {
    token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListImpersonatableUsersInput {
    #[serde(default)]
    search: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteAccountByEmailInput {
    #[allow(dead_code)]
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestAccountDeletionCodeInput {
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteAccountInput {
    code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignPermissionsInput {
    id: String,
    #[serde(default)]
    accessed_projects: Option<Vec<String>>,
    #[serde(default)]
    accessed_environments: Option<Vec<String>>,
    #[serde(default)]
    accessed_services: Option<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    accessed_git_providers: Option<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    accessed_servers: Option<Vec<String>>,
    #[serde(default)]
    can_create_projects: Option<bool>,
    #[serde(default)]
    can_create_services: Option<bool>,
    #[serde(default)]
    can_delete_projects: Option<bool>,
    #[serde(default)]
    can_delete_services: Option<bool>,
    #[serde(default)]
    can_access_to_docker: Option<bool>,
    #[serde(default)]
    can_access_to_traefik_files: Option<bool>,
    #[serde(default)]
    can_access_to_api: Option<bool>,
    #[serde(rename = "canAccessToSSHKeys", default)]
    can_access_to_ssh_keys: Option<bool>,
    #[serde(default)]
    can_access_to_git_providers: Option<bool>,
    #[serde(default)]
    can_delete_environments: Option<bool>,
    #[serde(default)]
    can_create_environments: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUserWithCredentialsInput {
    email: String,
    password: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendInvitationInput {
    invitation_id: String,
    notification_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToggleTemplateBookmarkInput {
    template_id: String,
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApiKeyResources {
    accessed_projects: Vec<String>,
    accessed_environments: Vec<String>,
    accessed_services: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApiKeyCapabilities {
    #[serde(default)]
    can_create_projects: bool,
    #[serde(default)]
    can_delete_projects: bool,
    #[serde(default)]
    can_create_environments: bool,
    #[serde(default)]
    can_delete_environments: bool,
    #[serde(default)]
    can_create_services: bool,
    #[serde(default)]
    can_delete_services: bool,
    #[serde(default)]
    can_access_to_docker: bool,
    #[serde(default)]
    can_access_to_traefik_files: bool,
    #[serde(rename = "canAccessToSSHKeys", default)]
    can_access_to_ssh_keys: bool,
    #[serde(default)]
    can_access_to_git_providers: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum ApiKeyAccess {
    ReadOnly {
        #[serde(default)]
        resources: Option<ApiKeyResources>,
    },
    Custom {
        capabilities: ApiKeyCapabilities,
        #[serde(default)]
        resources: Option<ApiKeyResources>,
    },
    Role {
        #[allow(dead_code)]
        role: String,
        #[serde(default)]
        #[allow(dead_code)]
        resources: Option<ApiKeyResources>,
    },
}

fn unique_ids(ids: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(ids.len());
    ids.iter()
        .filter(|id| seen.insert((*id).clone()))
        .cloned()
        .collect()
}

async fn validate_api_key_access(
    services: &AppServices,
    perms: &MemberPermissions,
    raw_access: &Value,
) -> Result<Value, TrpcError> {
    let access: ApiKeyAccess = serde_json::from_value(raw_access.clone())
        .map_err(|err| TrpcError::bad_request(format!("Invalid access configuration: {err}")))?;

    let resources = match &access {
        ApiKeyAccess::Role { .. } => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "Custom roles on API keys require an enterprise license and an owner or admin",
            ));
        }
        ApiKeyAccess::ReadOnly { resources } | ApiKeyAccess::Custom { resources, .. } => resources,
    };

    if let Some(resources) = resources {
        let projects = unique_ids(&resources.accessed_projects);
        let envs = unique_ids(&resources.accessed_environments);
        let services_list = unique_ids(&resources.accessed_services);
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

        if !services_list.is_empty() {
            let valid_count: i64 = sqlx::query_scalar(
                r#"
                SELECT count(*) FROM (
                    SELECT a."applicationId" AS id
                    FROM "application" a
                    INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND a."applicationId" = ANY($1)
                    UNION
                    SELECT c."composeId" AS id
                    FROM "compose" c
                    INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND c."composeId" = ANY($1)
                    UNION
                    SELECT s."postgresId" AS id
                    FROM "postgres" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND s."postgresId" = ANY($1)
                    UNION
                    SELECT s."mysqlId" AS id
                    FROM "mysql" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND s."mysqlId" = ANY($1)
                    UNION
                    SELECT s."mariadbId" AS id
                    FROM "mariadb" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND s."mariadbId" = ANY($1)
                    UNION
                    SELECT s."mongoId" AS id
                    FROM "mongo" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND s."mongoId" = ANY($1)
                    UNION
                    SELECT s."redisId" AS id
                    FROM "redis" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND s."redisId" = ANY($1)
                    UNION
                    SELECT s."libsqlId" AS id
                    FROM "libsql" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = $2 AND s."libsqlId" = ANY($1)
                ) org_services
                "#,
            )
            .bind(&services_list)
            .bind(&perms.organization_id)
            .fetch_one(&services.pool)
            .await
            .map_err(map_db_err)?;

            if valid_count != services_list.len() as i64 {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You don't have access to some of the selected resources",
                ));
            }
            if !privileged
                && !services_list
                    .iter()
                    .all(|id| perms.accessed_services.iter().any(|s| s == id))
            {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You don't have access to some of the selected resources",
                ));
            }
        }
    }

    serde_json::to_value(&access).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encode access configuration",
        )
    })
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

                let new_password_hash = if parsed.password.is_some() || parsed.current_password.is_some() {
                    if !svc.consume_verification_attempt(&session.user_id) {
                        return Err(TrpcError::new(
                            TrpcErrorCode::TooManyRequests,
                            "Too many failed attempts. Try again in a few minutes.",
                        ));
                    }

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
                    Some(new_hash)
                } else {
                    None
                };

                let update_image = parsed.image.is_some();
                let image_val = parsed.image.flatten();
                let now = Utc::now().naive_utc();
                let did_change_password = new_password_hash.is_some();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                if let Some(ref new_hash) = new_password_hash {
                    sqlx::query(
                        r#"
                        UPDATE "account"
                        SET "password" = $1, "updated_at" = $2
                        WHERE "user_id" = $3 AND "provider_id" = 'credential'
                        "#,
                    )
                    .bind(new_hash)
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
                }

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
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| {
                    if let sqlx::Error::Database(ref db_err) = err {
                        if db_err.code().as_deref() == Some("23505") {
                            return TrpcError::bad_request("Email is already in use");
                        }
                    }
                    map_db_err(err)
                })?;

                tx.commit().await.map_err(map_db_err)?;
                if did_change_password {
                    svc.reset_verification_attempts(&session.user_id);
                }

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

                let validated_access = match parsed.access {
                    Some(ref access) => Some(validate_api_key_access(&svc, &target_perms, access).await?),
                    None => None,
                };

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
                .bind(&validated_access)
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

    // 11. user.session (public)
    {
        router.register_query("user.session", move |_input, ctx| async move {
            let Ok(session) = require_session(&ctx) else {
                return Ok(Value::Null);
            };
            let Some(active_org_id) = session.active_organization_id else {
                return Ok(Value::Null);
            };
            Ok(json!({
                "user": { "id": session.user_id },
                "session": { "activeOrganizationId": active_org_id },
            }))
        });
    }

    // 12. user.signInRequirementStatus
    {
        let svc = Arc::clone(&services);
        router.register_query("user.signInRequirementStatus", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let org_id = session.active_organization_id.clone();

                let org = if let Some(ref oid) = org_id {
                    sqlx::query(
                        r#"SELECT "id", "name", "sign_in_requirement" FROM "organization" WHERE "id" = $1 LIMIT 1"#,
                    )
                    .bind(oid)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                } else {
                    None
                };

                let enforce_sso: bool = sqlx::query_scalar(
                    r#"SELECT COALESCE("enforceSSO", false) FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .unwrap_or(false);

                let account_providers: Vec<String> = sqlx::query_scalar(
                    r#"SELECT "provider_id" FROM "account" WHERE "user_id" = $1"#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let org_sso_providers: Vec<String> = if let Some(ref oid) = org_id {
                    sqlx::query_scalar(
                        r#"SELECT "provider_id" FROM "sso_provider" WHERE "organization_id" = $1"#,
                    )
                    .bind(oid)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                } else {
                    Vec::new()
                };

                let linked: HashSet<&str> = account_providers.iter().map(String::as_str).collect();
                let sso_provider_id = org_sso_providers
                    .iter()
                    .find(|p| linked.contains(p.as_str()))
                    .or_else(|| org_sso_providers.first())
                    .cloned();

                let two_factor_enabled: bool = sqlx::query_scalar(
                    r#"SELECT COALESCE("two_factor_enabled", false) FROM "user" WHERE "id" = $1"#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .unwrap_or(false);

                let has_password: bool = sqlx::query_scalar(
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

                let has_passkey: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "passkey" WHERE "user_id" = $1)"#,
                )
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let org_json = org.map(|r| {
                    json!({
                        "id": r.get::<String, _>("id"),
                        "name": r.get::<String, _>("name"),
                    })
                });

                Ok(json!({
                    "block": Value::Null,
                    "organization": org_json,
                    "userId": session.user_id,
                    "twoFactorEnabled": two_factor_enabled,
                    "hasPassword": has_password,
                    "hasPasskey": has_passkey,
                    "canChangeSignInFactors": !is_api_key_request(&ctx),
                    "enforceSSO": enforce_sso,
                    "ssoProviderId": sso_provider_id,
                }))
            }
        });
    }

    // 13. user.signInRequirementOrgs
    {
        let svc = Arc::clone(&services);
        router.register_query("user.signInRequirementOrgs", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let rows = sqlx::query(
                    r#"
                    SELECT o."id", o."name", o."sign_in_requirement"
                    FROM "organization" o
                    INNER JOIN "member" m ON m."organization_id" = o."id"
                    WHERE m."user_id" = $1
                      AND o."sign_in_requirement" IN ('two_factor', 'passkey')
                    ORDER BY o."name" ASC
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let mut two_factor = Vec::new();
                let mut passkey = Vec::new();
                for r in rows {
                    let req: String = r.get("sign_in_requirement");
                    let item = json!({
                        "id": r.get::<String, _>("id"),
                        "name": r.get::<String, _>("name"),
                    });
                    if req == "two_factor" {
                        two_factor.push(item);
                    } else if req == "passkey" {
                        passkey.push(item);
                    }
                }

                Ok(json!({
                    "twoFactor": two_factor,
                    "passkey": passkey,
                }))
            }
        });
    }

    // 14. user.listImpersonatableUsers (always FORBIDDEN in self-hosted OSS mode)
    {
        router.register_query("user.listImpersonatableUsers", move |input, ctx| async move {
            let _session = require_session(&ctx)?;
            let parsed: ListImpersonatableUsersInput = if input.is_null() {
                ListImpersonatableUsersInput {
                    search: String::new(),
                }
            } else {
                parse_input(input)?
            };
            if parsed.search.chars().count() > 255 {
                return Err(TrpcError::bad_request("Search must be at most 255 characters"));
            }
            Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "Only the root account can list users to impersonate",
            ))
        });
    }

    // 15. user.listSessions
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("user.listSessions", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let is_owner = perms.role == "owner";

                let rows = if is_owner {
                    sqlx::query(
                        r#"
                        SELECT
                            s."id",
                            s."user_id",
                            u."email",
                            u."firstName",
                            u."lastName",
                            s."ip_address",
                            s."user_agent",
                            s."created_at",
                            s."expires_at"
                        FROM "session" s
                        INNER JOIN "user" u ON u."id" = s."user_id"
                        INNER JOIN "member" m
                            ON m."user_id" = s."user_id" AND m."organization_id" = $1
                        ORDER BY s."created_at" DESC
                        "#,
                    )
                    .bind(&org_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                } else {
                    sqlx::query(
                        r#"
                        SELECT
                            s."id",
                            s."user_id",
                            u."email",
                            u."firstName",
                            u."lastName",
                            s."ip_address",
                            s."user_agent",
                            s."created_at",
                            s."expires_at"
                        FROM "session" s
                        INNER JOIN "user" u ON u."id" = s."user_id"
                        INNER JOIN "member" m
                            ON m."user_id" = s."user_id" AND m."organization_id" = $1
                        WHERE s."user_id" = $2
                        ORDER BY s."created_at" DESC
                        "#,
                    )
                    .bind(&org_id)
                    .bind(&session.user_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let out: Vec<SuperValue> = rows
                    .into_iter()
                    .map(|r| {
                        let id: String = r.get("id");
                        let is_current = id == session.session_id;
                        super_obj(vec![
                            ("id", SuperValue::String(id)),
                            ("userId", SuperValue::String(r.get("user_id"))),
                            ("email", SuperValue::String(r.get("email"))),
                            ("firstName", SuperValue::String(r.get("firstName"))),
                            ("lastName", SuperValue::String(r.get("lastName"))),
                            ("ipAddress", super_opt_str(r.get("ip_address"))),
                            ("userAgent", super_opt_str(r.get("user_agent"))),
                            ("createdAt", super_date(r.get("created_at"))),
                            ("expiresAt", super_date(r.get("expires_at"))),
                            ("isCurrent", SuperValue::Bool(is_current)),
                        ])
                    })
                    .collect();

                Ok(TrpcOutput::Super(SuperValue::Array(out)))
            }
        });
    }

    // 16. user.revokeSession
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.revokeSession", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SessionIdInput = parse_input(input)?;
                let is_owner = perms.role == "owner";

                let target = sqlx::query(
                    r#"
                    SELECT s."id", s."user_id"
                    FROM "session" s
                    INNER JOIN "member" m
                        ON m."user_id" = s."user_id" AND m."organization_id" = $1
                    WHERE s."id" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&org_id)
                .bind(&parsed.session_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(target) = target else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Session not found"));
                };

                let target_id: String = target.get("id");
                let target_user_id: String = target.get("user_id");

                if target_id == session.session_id {
                    return Err(TrpcError::bad_request(
                        "Cannot revoke your own session. Use logout instead.",
                    ));
                }
                if !is_owner && target_user_id != session.user_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You can only revoke your own sessions",
                    ));
                }

                sqlx::query(
                    r#"DELETE FROM "session" WHERE "id" = $1 AND "user_id" = $2"#,
                )
                .bind(&target_id)
                .bind(&target_user_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 17. user.getUserByToken (public)
    {
        let svc = Arc::clone(&services);
        router.register_query("user.getUserByToken", move |input, _ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: TokenInput = parse_input(input)?;
                if parsed.token.trim().is_empty() {
                    return Err(TrpcError::bad_request("Token is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT "id", "email", "status", "expires_at", "role", "inviter_id"
                    FROM "invitation"
                    WHERE "id" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.token)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Invitation not found",
                    ));
                };

                let email: String = row.get("email");
                let expires_at: NaiveDateTime = row.get("expires_at");
                let user_exists: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "user" WHERE lower("email") = lower($1))"#,
                )
                .bind(&email)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!({
                    "id": row.get::<String, _>("id"),
                    "email": email,
                    "status": row.get::<String, _>("status"),
                    "role": row.get::<Option<String>, _>("role"),
                    "inviterId": row.get::<String, _>("inviter_id"),
                    "isExpired": expires_at < Utc::now().naive_utc(),
                    "userAlreadyExists": user_exists,
                }))
            }
        });
    }

    // 18. user.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: UserIdInput = parse_input(input)?;

                if !is_admin_or_owner(&perms) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only owners or admins can delete users",
                    ));
                }

                let target_role: Option<String> = sqlx::query_scalar(
                    r#"
                    SELECT "role" FROM "member"
                    WHERE "user_id" = $1 AND "organization_id" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.user_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(target_role) = target_role else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Target user is not a member of this organization",
                    ));
                };

                if target_role == "owner" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You cannot delete the organization owner",
                    ));
                }

                let instance_owner_id = resolve_instance_owner_id(&svc.pool).await?;
                if instance_owner_id.as_deref() == Some(parsed.user_id.as_str()) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You cannot delete the instance owner",
                    ));
                }

                if target_role == "admin" && parsed.user_id == session.user_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Admins cannot delete themselves. Ask the owner or another admin.",
                    ));
                }

                if perms.role == "admin" && target_role == "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the organization owner can delete admins. Admins can only delete members.",
                    ));
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                transfer_git_providers_to_org_owners(&mut tx, &parsed.user_id).await?;
                sqlx::query(r#"DELETE FROM "user" WHERE "id" = $1"#)
                    .bind(&parsed.user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                tx.commit().await.map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 19. user.requestAccountDeletionCode
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.requestAccountDeletionCode", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                if is_api_key_request(&ctx) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Account deletion cannot be performed with an API key",
                    ));
                }
                let parsed: RequestAccountDeletionCodeInput = if input.is_null() {
                    RequestAccountDeletionCodeInput { password: None }
                } else {
                    parse_input(input)?
                };

                let owns_org: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "organization" WHERE "owner_id" = $1)"#,
                )
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                if !owns_org {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only organization owners can delete their account",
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

                if let Some(Some(hash)) = stored_hash {
                    if !svc.consume_verification_attempt(&session.user_id) {
                        return Err(TrpcError::new(
                            TrpcErrorCode::TooManyRequests,
                            "Too many failed attempts. Try again in a few minutes.",
                        ));
                    }
                    let pw = parsed.password.unwrap_or_default();
                    let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
                        .await
                        .map_err(|_| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                "Password verification failed",
                            )
                        })?;
                    if !ok {
                        return Err(TrpcError::bad_request("The password is incorrect"));
                    }
                    svc.reset_verification_attempts(&session.user_id);
                }

                let identifier = format!("{ACCOUNT_DELETION_IDENTIFIER_PREFIX}{}", session.user_id);
                let code = generate_deletion_code();
                let code_hash = hash_deletion_code(&code);
                let now = Utc::now().naive_utc();
                let expires_at = now + Duration::minutes(ACCOUNT_DELETION_CODE_TTL_MINUTES);
                let ver_id = generate_id();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                sqlx::query(r#"DELETE FROM "verification" WHERE "identifier" = $1"#)
                    .bind(&identifier)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                sqlx::query(
                    r#"
                    INSERT INTO "verification" ("id", "identifier", "value", "expires_at", "created_at", "updated_at")
                    VALUES ($1, $2, $3, $4, $5, $5)
                    "#,
                )
                .bind(&ver_id)
                .bind(&identifier)
                .bind(&code_hash)
                .bind(expires_at)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({ "expiresInMinutes": ACCOUNT_DELETION_CODE_TTL_MINUTES }))
            }
        });
    }

    // 20. user.deleteAccount
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.deleteAccount", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                if is_api_key_request(&ctx) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Account deletion cannot be performed with an API key",
                    ));
                }
                let parsed: DeleteAccountInput = parse_input(input)?;
                let trimmed_code = parsed.code.trim();
                if trimmed_code.is_empty() {
                    return Err(TrpcError::bad_request("Verification code is required"));
                }

                let owns_org: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "organization" WHERE "owner_id" = $1)"#,
                )
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                if !owns_org {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only organization owners can delete their account",
                    ));
                }

                if !svc.consume_verification_attempt(&session.user_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::TooManyRequests,
                        "Too many failed attempts. Try again in a few minutes.",
                    ));
                }

                let identifier = format!("{ACCOUNT_DELETION_IDENTIFIER_PREFIX}{}", session.user_id);
                let now = Utc::now().naive_utc();
                let row = sqlx::query(
                    r#"
                    SELECT "id", "value", "expires_at"
                    FROM "verification"
                    WHERE "identifier" = $1
                    ORDER BY "created_at" DESC NULLS LAST
                    LIMIT 1
                    "#,
                )
                .bind(&identifier)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::bad_request(
                        "Invalid or expired account deletion code",
                    ));
                };

                let ver_id: String = row.get("id");
                let stored_hash: String = row.get("value");
                let expires_at: NaiveDateTime = row.get("expires_at");

                if expires_at <= now {
                    sqlx::query(r#"DELETE FROM "verification" WHERE "id" = $1"#)
                        .bind(&ver_id)
                        .execute(&svc.pool)
                        .await
                        .map_err(map_db_err)?;
                    return Err(TrpcError::bad_request(
                        "Invalid or expired account deletion code",
                    ));
                }

                let candidate_hash = hash_deletion_code(trimmed_code);
                if !ct_eq(stored_hash.as_bytes(), candidate_hash.as_bytes()) {
                    return Err(TrpcError::bad_request(
                        "Invalid or expired account deletion code",
                    ));
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let consumed: Option<String> = sqlx::query_scalar(
                    r#"DELETE FROM "verification" WHERE "id" = $1 AND "identifier" = $2 RETURNING "id""#,
                )
                .bind(&ver_id)
                .bind(&identifier)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;
                if consumed.is_none() {
                    return Err(TrpcError::bad_request(
                        "Invalid or expired account deletion code",
                    ));
                }

                transfer_git_providers_to_org_owners(&mut tx, &session.user_id).await?;
                sqlx::query(r#"DELETE FROM "user" WHERE "id" = $1"#)
                    .bind(&session.user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                tx.commit().await.map_err(map_db_err)?;
                svc.reset_verification_attempts(&session.user_id);

                Ok(Value::Bool(true))
            }
        });
    }

    // 21. user.deleteAccountByEmail (always FORBIDDEN in self-hosted OSS mode)
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.deleteAccountByEmail", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let _parsed: DeleteAccountByEmailInput = parse_input(input)?;
                Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "Only the root account can delete accounts by email",
                ))
            }
        });
    }

    // 22. user.assignPermissions
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.assignPermissions", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "update")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: AssignPermissionsInput = parse_input(input)?;

                let target_exists: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (
                        SELECT 1 FROM "member"
                        WHERE "user_id" = $1 AND "organization_id" = $2
                    )
                    "#,
                )
                .bind(&parsed.id)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if !target_exists {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "User not found in this organization",
                    ));
                }

                // Note: accessedGitProviders and accessedServers are enterprise-only and
                // intentionally not mutated in self-hosted OSS mode.
                sqlx::query(
                    r#"
                    UPDATE "member"
                    SET
                        "accesedProjects" = COALESCE($1, "accesedProjects"),
                        "accessedEnvironments" = COALESCE($2, "accessedEnvironments"),
                        "accesedServices" = COALESCE($3, "accesedServices"),
                        "canCreateProjects" = COALESCE($4, "canCreateProjects"),
                        "canCreateServices" = COALESCE($5, "canCreateServices"),
                        "canDeleteProjects" = COALESCE($6, "canDeleteProjects"),
                        "canDeleteServices" = COALESCE($7, "canDeleteServices"),
                        "canAccessToDocker" = COALESCE($8, "canAccessToDocker"),
                        "canAccessToTraefikFiles" = COALESCE($9, "canAccessToTraefikFiles"),
                        "canAccessToAPI" = COALESCE($10, "canAccessToAPI"),
                        "canAccessToSSHKeys" = COALESCE($11, "canAccessToSSHKeys"),
                        "canAccessToGitProviders" = COALESCE($12, "canAccessToGitProviders"),
                        "canDeleteEnvironments" = COALESCE($13, "canDeleteEnvironments"),
                        "canCreateEnvironments" = COALESCE($14, "canCreateEnvironments")
                    WHERE "user_id" = $15 AND "organization_id" = $16
                    "#,
                )
                .bind(parsed.accessed_projects)
                .bind(parsed.accessed_environments)
                .bind(parsed.accessed_services)
                .bind(parsed.can_create_projects)
                .bind(parsed.can_create_services)
                .bind(parsed.can_delete_projects)
                .bind(parsed.can_delete_services)
                .bind(parsed.can_access_to_docker)
                .bind(parsed.can_access_to_traefik_files)
                .bind(parsed.can_access_to_api)
                .bind(parsed.can_access_to_ssh_keys)
                .bind(parsed.can_access_to_git_providers)
                .bind(parsed.can_delete_environments)
                .bind(parsed.can_create_environments)
                .bind(&parsed.id)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 23. user.getInvitations
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("user.getInvitations", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let now = Utc::now().naive_utc();
                let rows = sqlx::query(
                    r#"
                    SELECT
                        i."id",
                        i."organization_id",
                        i."email",
                        i."role",
                        i."status",
                        i."expires_at",
                        i."inviter_id",
                        i."team_id",
                        i."created_at",
                        o."id" AS o_id,
                        o."name" AS o_name,
                        o."slug" AS o_slug,
                        o."logo" AS o_logo
                    FROM "invitation" i
                    INNER JOIN "organization" o ON o."id" = i."organization_id"
                    WHERE lower(i."email") = lower($1)
                      AND i."expires_at" > $2
                      AND i."status" = 'pending'
                    ORDER BY i."created_at" DESC
                    "#,
                )
                .bind(&session.email)
                .bind(now)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<SuperValue> = rows
                    .into_iter()
                    .map(|r| {
                        super_obj(vec![
                            ("id", SuperValue::String(r.get("id"))),
                            ("organizationId", SuperValue::String(r.get("organization_id"))),
                            ("email", SuperValue::String(r.get("email"))),
                            ("role", super_opt_str(r.get("role"))),
                            ("status", SuperValue::String(r.get("status"))),
                            ("expiresAt", super_date(r.get("expires_at"))),
                            ("inviterId", SuperValue::String(r.get("inviter_id"))),
                            ("teamId", super_opt_str(r.get("team_id"))),
                            ("createdAt", super_date(r.get("created_at"))),
                            (
                                "organization",
                                super_obj(vec![
                                    ("id", SuperValue::String(r.get("o_id"))),
                                    ("name", SuperValue::String(r.get("o_name"))),
                                    ("slug", super_opt_str(r.get("o_slug"))),
                                    ("logo", super_opt_str(r.get("o_logo"))),
                                ]),
                            ),
                        ])
                    })
                    .collect();

                Ok(TrpcOutput::Super(SuperValue::Array(out)))
            }
        });
    }

    // 24. user.generateToken
    {
        router.register_mutation("user.generateToken", move |_input, ctx| async move {
            let _session = require_session(&ctx)?;
            Ok(Value::String(generate_random_secret(24)))
        });
    }

    // 25. user.createUserWithCredentials
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.createUserWithCredentials", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: CreateUserWithCredentialsInput = parse_input(input)?;

                let email = normalize_email(&parsed.email);
                if !is_valid_email(&email) {
                    return Err(TrpcError::bad_request("Please enter a valid email address"));
                }

                let role = parsed.role.trim().to_owned();
                if role.is_empty() {
                    return Err(TrpcError::bad_request("Role is required"));
                }
                if role == "owner" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Cannot create a user with the owner role",
                    ));
                }

                if parsed.password.len() > MAX_PASSWORD_BYTES {
                    return Err(TrpcError::bad_request(format!(
                        "Password must be at most {MAX_PASSWORD_BYTES} bytes"
                    )));
                }
                if !is_strong_password(&parsed.password) {
                    return Err(TrpcError::bad_request(
                        "Password must be at least 8 characters and include an uppercase letter, a lowercase letter, a number and a special character",
                    ));
                }

                let pw = parsed.password;
                let pw_hash = tokio::task::spawn_blocking(move || hash_password(&pw))
                    .await
                    .map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Password hashing failed",
                        )
                    })?
                    .map_err(map_auth_err)?;

                let now = Utc::now().naive_utc();
                let created_at_str = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                let user_id = generate_id();
                let account_id = generate_id();
                let member_id = generate_id();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                let exists: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "user" WHERE lower("email") = $1)"#,
                )
                .bind(&email)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
                if exists {
                    return Err(TrpcError::bad_request(
                        "This email already has an account. Use the invitation link flow for existing users.",
                    ));
                }

                sqlx::query(
                    r#"
                    INSERT INTO "user" (
                        "id", "firstName", "lastName", "email", "email_verified",
                        "role", "createdAt", "created_at", "updated_at"
                    )
                    VALUES ($1, '', '', $2, true, 'user', $3, $4, $4)
                    "#,
                )
                .bind(&user_id)
                .bind(&email)
                .bind(&created_at_str)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "account" (
                        "id", "account_id", "provider_id", "user_id", "password",
                        "created_at", "updated_at"
                    )
                    VALUES ($1, $2, 'credential', $2, $3, $4, $4)
                    "#,
                )
                .bind(&account_id)
                .bind(&user_id)
                .bind(&pw_hash)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "member" (
                        "id", "organization_id", "user_id", "role", "created_at", "is_default"
                    )
                    VALUES ($1, $2, $3, $4, $5, true)
                    "#,
                )
                .bind(&member_id)
                .bind(&org_id)
                .bind(&user_id)
                .bind(&role)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    UPDATE "invitation"
                    SET "status" = 'canceled'
                    WHERE "organization_id" = $1
                      AND lower("email") = $2
                      AND "status" = 'pending'
                    "#,
                )
                .bind(&org_id)
                .bind(&email)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "userId": user_id,
                    "email": email,
                    "role": role,
                }))
            }
        });
    }

    // 26. user.sendInvitation
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.sendInvitation", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: SendInvitationInput = parse_input(input)?;
                if parsed.invitation_id.trim().is_empty() || parsed.notification_id.trim().is_empty()
                {
                    return Err(TrpcError::bad_request(
                        "invitationId and notificationId are required",
                    ));
                }

                // Cross-org guard: notification must belong to the active org and have an email/resend provider.
                let notif = sqlx::query(
                    r#"
                    SELECT "emailId", "resendId"
                    FROM "notification"
                    WHERE "notificationId" = $1 AND "organizationId" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.notification_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(notif) = notif else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Notification not found",
                    ));
                };

                let email_id: Option<String> = notif.get("emailId");
                let resend_id: Option<String> = notif.get("resendId");
                if email_id.is_none() && resend_id.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Email provider not found",
                    ));
                }

                // Cross-org guard: invitation must belong to the active org.
                let inv_exists: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (
                        SELECT 1 FROM "invitation"
                        WHERE "id" = $1 AND "organization_id" = $2
                    )
                    "#,
                )
                .bind(&parsed.invitation_id)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if !inv_exists {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Invitation not found",
                    ));
                }

                let settings = sqlx::query(
                    r#"
                    SELECT "host", "https", "serverIp"
                    FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    "#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let base_url = match settings {
                    Some(r) => {
                        let host: Option<String> = r.get("host");
                        let https: bool = r.get("https");
                        let server_ip: Option<String> = r.get("serverIp");
                        if let Some(h) = host.filter(|s| !s.is_empty()) {
                            let scheme = if https { "https" } else { "http" };
                            format!("{scheme}://{h}")
                        } else if let Some(ip) = server_ip.filter(|s| !s.is_empty()) {
                            format!("http://{ip}:3000")
                        } else {
                            "http://localhost:3000".to_owned()
                        }
                    }
                    None => "http://localhost:3000".to_owned(),
                };

                let invite_link = format!("{base_url}/invitation?token={}", parsed.invitation_id);
                Ok(Value::String(invite_link))
            }
        });
    }

    // 27. user.getBookmarkedTemplates
    {
        let svc = Arc::clone(&services);
        router.register_query("user.getBookmarkedTemplates", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let templates: Option<Option<Vec<String>>> = sqlx::query_scalar(
                    r#"SELECT "bookmarkedTemplates" FROM "user" WHERE "id" = $1"#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!(templates.flatten().unwrap_or_default()))
            }
        });
    }

    // 28. user.toggleTemplateBookmark
    {
        let svc = Arc::clone(&services);
        router.register_mutation("user.toggleTemplateBookmark", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: ToggleTemplateBookmarkInput = parse_input(input)?;
                if parsed.template_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("templateId is required"));
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let current: Option<Option<Vec<String>>> = sqlx::query_scalar(
                    r#"SELECT "bookmarkedTemplates" FROM "user" WHERE "id" = $1 FOR UPDATE"#,
                )
                .bind(&session.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let mut list = current.flatten().unwrap_or_default();
                let is_bookmarked = list.iter().any(|id| id == &parsed.template_id);
                if is_bookmarked {
                    list.retain(|id| id != &parsed.template_id);
                } else {
                    list.push(parsed.template_id);
                }

                sqlx::query(
                    r#"UPDATE "user" SET "bookmarkedTemplates" = $1 WHERE "id" = $2"#,
                )
                .bind(&list)
                .bind(&session.user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({ "isBookmarked": !is_bookmarked }))
            }
        });
    }

    // 29. user.listPasskeys (protected query — safe columns only, scoped to session.user_id)
    {
        let svc = Arc::clone(&services);
        router.register_query("user.listPasskeys", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let rows = sqlx::query(
                    r#"
                    SELECT
                        "id",
                        "name",
                        "device_type",
                        "backed_up",
                        "created_at",
                        "aaguid"
                    FROM "passkey"
                    WHERE "user_id" = $1
                    ORDER BY "created_at" DESC NULLS LAST
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        let created_at: Option<NaiveDateTime> = r.get("created_at");
                        json!({
                            "id": r.get::<String, _>("id"),
                            "name": r.get::<Option<String>, _>("name"),
                            "deviceType": r.get::<String, _>("device_type"),
                            "backedUp": r.get::<bool, _>("backed_up"),
                            "createdAt": created_at.map(|dt| dt.and_utc().to_rfc3339()),
                            "aaguid": r.get::<Option<String>, _>("aaguid"),
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 30. user.getBackups (admin query — scoped to session.user_id and active org, no secrets)
    {
        let svc = Arc::clone(&services);
        router.register_query("user.getBackups", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if !is_admin_or_owner(&perms) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You must be an admin or owner to view backups",
                    ));
                }

                let user_row = sqlx::query(
                    r#"
                    SELECT
                        u."id",
                        u."firstName",
                        u."lastName",
                        u."email",
                        u."image",
                        u."allowImpersonation",
                        u."enablePaidFeatures",
                        u."created_at",
                        u."updated_at"
                    FROM "member" m
                    JOIN "user" u ON u."id" = m."user_id"
                    WHERE m."user_id" = $1 AND m."organization_id" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&session.user_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(u) = user_row else {
                    return Ok(Value::Null);
                };

                let backup_rows = sqlx::query(
                    r#"
                    SELECT
                        b."backupId",
                        b."appName",
                        b."schedule",
                        b."enabled",
                        b."database",
                        b."prefix",
                        b."customName",
                        b."serviceName",
                        b."destinationId",
                        b."keepLatestCount",
                        b."includeEncryptionKey",
                        b."backupType"::text AS "backupType",
                        b."databaseType"::text AS "databaseType",
                        b."composeId",
                        b."postgresId",
                        b."mariadbId",
                        b."mysqlId",
                        b."mongoId",
                        b."libsqlId",
                        b."userId",
                        d."name" AS "dest_name",
                        d."provider" AS "dest_provider",
                        d."bucket" AS "dest_bucket",
                        d."region" AS "dest_region",
                        d."endpoint" AS "dest_endpoint",
                        d."additionalFlags" AS "dest_additionalFlags",
                        d."encryptionEnabled" AS "dest_encryptionEnabled",
                        d."organizationId" AS "dest_organizationId",
                        d."createdAt" AS "dest_createdAt"
                    FROM "backup" b
                    JOIN "destination" d ON d."destinationId" = b."destinationId"
                    WHERE b."userId" = $1 AND d."organizationId" = $2
                    ORDER BY b."backupId" ASC
                    "#,
                )
                .bind(&session.user_id)
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let backup_ids: Vec<String> = backup_rows
                    .iter()
                    .map(|r| r.get::<String, _>("backupId"))
                    .collect();

                let dep_rows = if backup_ids.is_empty() {
                    Vec::new()
                } else {
                    sqlx::query(
                        r#"
                        SELECT
                            "deploymentId",
                            "title",
                            "description",
                            "status"::text AS "status",
                            "logPath",
                            "createdAt",
                            "startedAt",
                            "finishedAt",
                            "errorMessage",
                            "backupId"
                        FROM "deployment"
                        WHERE "backupId" = ANY($1)
                        ORDER BY "createdAt" DESC NULLS LAST
                        "#,
                    )
                    .bind(&backup_ids)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let mut deps_by_backup: std::collections::HashMap<String, Vec<Value>> =
                    std::collections::HashMap::new();
                for d in dep_rows {
                    let bid: String = d.get("backupId");
                    deps_by_backup.entry(bid).or_default().push(json!({
                        "deploymentId": d.get::<String, _>("deploymentId"),
                        "title": d.get::<String, _>("title"),
                        "description": d.get::<Option<String>, _>("description"),
                        "status": d.get::<Option<String>, _>("status"),
                        "logPath": d.get::<String, _>("logPath"),
                        "createdAt": d.get::<Option<String>, _>("createdAt"),
                        "startedAt": d.get::<Option<String>, _>("startedAt"),
                        "finishedAt": d.get::<Option<String>, _>("finishedAt"),
                        "errorMessage": d.get::<Option<String>, _>("errorMessage"),
                    }));
                }

                let backups: Vec<Value> = backup_rows
                    .into_iter()
                    .map(|r| {
                        let bid: String = r.get("backupId");
                        let deployments = deps_by_backup.remove(&bid).unwrap_or_default();
                        json!({
                            "backupId": bid,
                            "appName": r.get::<String, _>("appName"),
                            "schedule": r.get::<String, _>("schedule"),
                            "enabled": r.get::<Option<bool>, _>("enabled"),
                            "database": r.get::<String, _>("database"),
                            "prefix": r.get::<String, _>("prefix"),
                            "customName": r.get::<Option<String>, _>("customName"),
                            "serviceName": r.get::<Option<String>, _>("serviceName"),
                            "destinationId": r.get::<String, _>("destinationId"),
                            "keepLatestCount": r.get::<Option<i32>, _>("keepLatestCount"),
                            "includeEncryptionKey": r.get::<Option<bool>, _>("includeEncryptionKey"),
                            "backupType": r.get::<String, _>("backupType"),
                            "databaseType": r.get::<String, _>("databaseType"),
                            "composeId": r.get::<Option<String>, _>("composeId"),
                            "postgresId": r.get::<Option<String>, _>("postgresId"),
                            "mariadbId": r.get::<Option<String>, _>("mariadbId"),
                            "mysqlId": r.get::<Option<String>, _>("mysqlId"),
                            "mongoId": r.get::<Option<String>, _>("mongoId"),
                            "libsqlId": r.get::<Option<String>, _>("libsqlId"),
                            "userId": r.get::<Option<String>, _>("userId"),
                            "destination": {
                                "destinationId": r.get::<String, _>("destinationId"),
                                "name": r.get::<String, _>("dest_name"),
                                "provider": r.get::<Option<String>, _>("dest_provider"),
                                "bucket": r.get::<String, _>("dest_bucket"),
                                "region": r.get::<String, _>("dest_region"),
                                "endpoint": r.get::<String, _>("dest_endpoint"),
                                "additionalFlags": r.get::<Option<Vec<String>>, _>("dest_additionalFlags"),
                                "encryptionEnabled": r.get::<bool, _>("dest_encryptionEnabled"),
                                "organizationId": r.get::<String, _>("dest_organizationId"),
                                "createdAt": r.get::<Option<NaiveDateTime>, _>("dest_createdAt").map(|dt| dt.and_utc().to_rfc3339()),
                            },
                            "deployments": deployments,
                        })
                    })
                    .collect();

                let api_key_rows = sqlx::query(
                    r#"
                    SELECT
                        "id",
                        "name",
                        "prefix",
                        "enabled",
                        "expires_at",
                        "created_at",
                        "access"
                    FROM "apikey"
                    WHERE "reference_id" = $1
                    ORDER BY "created_at" DESC NULLS LAST
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let api_keys: Vec<Value> = api_key_rows
                    .into_iter()
                    .map(|k| {
                        let expires_at: Option<NaiveDateTime> = k.get("expires_at");
                        let created_at: Option<NaiveDateTime> = k.get("created_at");
                        json!({
                            "id": k.get::<String, _>("id"),
                            "name": k.get::<Option<String>, _>("name"),
                            "prefix": k.get::<Option<String>, _>("prefix"),
                            "enabled": k.get::<Option<bool>, _>("enabled"),
                            "expiresAt": expires_at.map(|dt| dt.and_utc().to_rfc3339()),
                            "createdAt": created_at.map(|dt| dt.and_utc().to_rfc3339()),
                            "access": k.get::<Option<Value>, _>("access"),
                        })
                    })
                    .collect();

                let created_at: Option<NaiveDateTime> = u.get("created_at");
                let updated_at: Option<NaiveDateTime> = u.get("updated_at");
                Ok(json!({
                    "id": u.get::<String, _>("id"),
                    "firstName": u.get::<String, _>("firstName"),
                    "lastName": u.get::<String, _>("lastName"),
                    "email": u.get::<String, _>("email"),
                    "image": u.get::<Option<String>, _>("image"),
                    "allowImpersonation": u.get::<bool, _>("allowImpersonation"),
                    "enablePaidFeatures": u.get::<bool, _>("enablePaidFeatures"),
                    "createdAt": created_at.map(|dt| dt.and_utc().to_rfc3339()),
                    "updatedAt": updated_at.map(|dt| dt.and_utc().to_rfc3339()),
                    "backups": backups,
                    "apiKeys": api_keys,
                }))
            }
        });
    }

    // 31. user.getMonitoringStatus (monitoring:read — never returns agent token)
    {
        let svc = Arc::clone(&services);
        router.register_query("user.getMonitoringStatus", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "monitoring", "read")?;

                let enabled_features: bool = sqlx::query_scalar(
                    r#"
                    SELECT u."enablePaidFeatures"
                    FROM "organization" o
                    JOIN "user" u ON u."id" = o."owner_id"
                    WHERE o."id" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .unwrap_or(false);

                let agent_config: Option<Value> = sqlx::query_scalar(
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

                let enabled = agent_config
                    .and_then(|c| c.get("token").and_then(Value::as_str).map(|t| !t.is_empty()))
                    .unwrap_or(false);

                Ok(json!({
                    "enabledFeatures": enabled_features,
                    "enabled": enabled,
                }))
            }
        });
    }

    // 32. user.getServerMetrics (monitoring:read — safe caller profile scoped to org)
    {
        let svc = Arc::clone(&services);
        router.register_query("user.getServerMetrics", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "monitoring", "read")?;

                let row = sqlx::query(
                    r#"
                    SELECT
                        u."id",
                        u."firstName",
                        u."lastName",
                        u."email",
                        u."image",
                        u."allowImpersonation",
                        u."enablePaidFeatures",
                        u."created_at",
                        u."updated_at"
                    FROM "member" m
                    JOIN "user" u ON u."id" = m."user_id"
                    WHERE m."user_id" = $1 AND m."organization_id" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&session.user_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(u) = row else {
                    return Ok(Value::Null);
                };

                let created_at: Option<NaiveDateTime> = u.get("created_at");
                let updated_at: Option<NaiveDateTime> = u.get("updated_at");
                Ok(json!({
                    "id": u.get::<String, _>("id"),
                    "firstName": u.get::<String, _>("firstName"),
                    "lastName": u.get::<String, _>("lastName"),
                    "email": u.get::<String, _>("email"),
                    "image": u.get::<Option<String>, _>("image"),
                    "allowImpersonation": u.get::<bool, _>("allowImpersonation"),
                    "enablePaidFeatures": u.get::<bool, _>("enablePaidFeatures"),
                    "createdAt": created_at.map(|dt| dt.and_utc().to_rfc3339()),
                    "updatedAt": updated_at.map(|dt| dt.and_utc().to_rfc3339()),
                }))
            }
        });
    }
}
