//! Port of upstream `organization` tRPC router (14 procedures).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{Duration, NaiveDateTime, Utc};
use dogploy_trpc::{SuperValue, TrpcError, TrpcErrorCode, TrpcOutput, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, is_sso_enforced, is_valid_email,
    map_db_err, parse_input, require_org_ctx, require_permission, require_sensitive_verification,
    require_session, super_date, super_obj, super_opt_str, AppServices,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOrgInput {
    name: String,
    #[serde(default)]
    logo: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgIdInput {
    organization_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateOrgInput {
    organization_id: String,
    name: String,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    logo: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    default_role: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SensitiveActionInput {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignInRequirementInput {
    requirement: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteMemberInput {
    email: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveInvitationInput {
    invitation_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMemberRoleInput {
    member_id: String,
    role: String,
}

fn org_row_to_super(row: &PgRow) -> SuperValue {
    super_obj(vec![
        ("id", SuperValue::String(row.get("id"))),
        ("name", SuperValue::String(row.get("name"))),
        ("slug", super_opt_str(row.get("slug"))),
        ("logo", super_opt_str(row.get("logo"))),
        ("createdAt", super_date(row.get("created_at"))),
        ("metadata", super_opt_str(row.get("metadata"))),
        ("defaultRole", super_opt_str(row.get("default_role"))),
        (
            "requireSensitiveActionVerification",
            SuperValue::Bool(row.get("require_sensitive_action_verification")),
        ),
        (
            "signInRequirement",
            SuperValue::String(row.get("sign_in_requirement")),
        ),
        ("ownerId", SuperValue::String(row.get("owner_id"))),
    ])
}

fn invitation_row_to_super(row: &PgRow) -> SuperValue {
    super_obj(vec![
        ("id", SuperValue::String(row.get("id"))),
        (
            "organizationId",
            SuperValue::String(row.get("organization_id")),
        ),
        ("email", SuperValue::String(row.get("email"))),
        ("role", super_opt_str(row.get("role"))),
        ("status", SuperValue::String(row.get("status"))),
        ("expiresAt", super_date(row.get("expires_at"))),
        ("inviterId", SuperValue::String(row.get("inviter_id"))),
        ("teamId", super_opt_str(row.get("team_id"))),
        ("createdAt", super_date(row.get("created_at"))),
    ])
}

const ORG_SELECT_COLS: &str = r#"
    "id", "name", "slug", "logo", "created_at", "metadata",
    "default_role", "require_sensitive_action_verification",
    "sign_in_requirement", "owner_id"
"#;

async fn fetch_org_member_role(
    services: &AppServices,
    user_id: &str,
    org_id: &str,
) -> Result<Option<(String, String)>, TrpcError> {
    sqlx::query_as::<_, (String, String)>(
        r#"
        SELECT m."role", o."owner_id"
        FROM "member" m
        INNER JOIN "organization" o ON o."id" = m."organization_id"
        WHERE m."user_id" = $1 AND m."organization_id" = $2
        ORDER BY m."is_default" DESC, m."created_at" DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. organization.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation_typed("organization.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: CreateOrgInput = parse_input(input)?;
                let name = parsed.name.trim().to_owned();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("Organization name is required"));
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                // Share the instance owner lock so concurrent ownership transfer cannot miss this org.
                let settings_row = sqlx::query(
                    r#"
                    SELECT "id", "instanceOwnerId"
                    FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    FOR SHARE
                    "#,
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let Some(settings_row) = settings_row else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Web server settings not found",
                    ));
                };

                let configured_owner: Option<String> = settings_row.get("instanceOwnerId");
                let instance_owner_id = match configured_owner {
                    Some(id) => Some(id),
                    None => sqlx::query_scalar::<_, String>(
                        r#"
                        SELECT m."user_id"
                        FROM "member" m
                        INNER JOIN "user" u ON u."id" = m."user_id"
                        WHERE m."role" = 'owner'
                        ORDER BY u."createdAt" ASC
                        LIMIT 1
                        "#,
                    )
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_db_err)?,
                };

                if instance_owner_id.as_deref() != Some(session.user_id.as_str()) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the instance owner can create an organization",
                    ));
                }

                let org_id = generate_id();
                let slug = generate_id();
                let member_id = generate_id();
                let now = Utc::now().naive_utc();

                let created = sqlx::query(&format!(
                    r#"
                    INSERT INTO "organization" ("id", "name", "slug", "logo", "created_at", "owner_id")
                    VALUES ($1, $2, $3, $4, $5, $6)
                    RETURNING {ORG_SELECT_COLS}
                    "#
                ))
                .bind(&org_id)
                .bind(&name)
                .bind(&slug)
                .bind(&parsed.logo)
                .bind(now)
                .bind(&session.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
                    VALUES ($1, $2, $3, 'owner', $4, false)
                    "#,
                )
                .bind(&member_id)
                .bind(&org_id)
                .bind(&session.user_id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;
                Ok(TrpcOutput::Super(org_row_to_super(&created)))
            }
        });
    }

    // 2. organization.all
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("organization.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let org_rows = sqlx::query(&format!(
                    r#"
                    SELECT {ORG_SELECT_COLS}
                    FROM "organization" o
                    WHERE EXISTS (
                        SELECT 1 FROM "member" m
                        WHERE m."organization_id" = o."id" AND m."user_id" = $1
                    )
                    ORDER BY o."created_at" ASC
                    "#
                ))
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let member_rows = sqlx::query(
                    r#"
                    SELECT
                        "id", "organization_id", "user_id", "role", "created_at", "team_id", "is_default",
                        "canCreateProjects", "canAccessToSSHKeys", "canCreateServices",
                        "canDeleteProjects", "canDeleteServices", "canAccessToDocker",
                        "canAccessToAPI", "canAccessToGitProviders", "canAccessToTraefikFiles",
                        "canCreateEnvironments", "canDeleteEnvironments",
                        "accessedGitProviders", "accessedServers"
                    FROM "member"
                    WHERE "user_id" = $1
                    ORDER BY "is_default" DESC, "created_at" DESC
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let mut members_by_org: HashMap<String, Vec<SuperValue>> = HashMap::new();
                for mr in member_rows {
                    let org_id: String = mr.get("organization_id");
                    let m_val = super_obj(vec![
                        ("id", SuperValue::String(mr.get("id"))),
                        ("organizationId", SuperValue::String(org_id.clone())),
                        ("userId", SuperValue::String(mr.get("user_id"))),
                        ("role", SuperValue::String(mr.get("role"))),
                        ("createdAt", super_date(mr.get("created_at"))),
                        ("teamId", super_opt_str(mr.get("team_id"))),
                        ("isDefault", SuperValue::Bool(mr.get("is_default"))),
                        (
                            "canCreateProjects",
                            SuperValue::Bool(mr.get("canCreateProjects")),
                        ),
                        (
                            "canAccessToSSHKeys",
                            SuperValue::Bool(mr.get("canAccessToSSHKeys")),
                        ),
                        (
                            "canCreateServices",
                            SuperValue::Bool(mr.get("canCreateServices")),
                        ),
                        (
                            "canDeleteProjects",
                            SuperValue::Bool(mr.get("canDeleteProjects")),
                        ),
                        (
                            "canDeleteServices",
                            SuperValue::Bool(mr.get("canDeleteServices")),
                        ),
                        (
                            "canAccessToDocker",
                            SuperValue::Bool(mr.get("canAccessToDocker")),
                        ),
                        (
                            "canAccessToAPI",
                            SuperValue::Bool(mr.get("canAccessToAPI")),
                        ),
                        (
                            "canAccessToGitProviders",
                            SuperValue::Bool(mr.get("canAccessToGitProviders")),
                        ),
                        (
                            "canAccessToTraefikFiles",
                            SuperValue::Bool(mr.get("canAccessToTraefikFiles")),
                        ),
                        (
                            "canCreateEnvironments",
                            SuperValue::Bool(mr.get("canCreateEnvironments")),
                        ),
                        (
                            "canDeleteEnvironments",
                            SuperValue::Bool(mr.get("canDeleteEnvironments")),
                        ),
                        (
                            "accessedGitProviders",
                            SuperValue::Array(
                                mr.get::<Vec<String>, _>("accessedGitProviders")
                                    .into_iter()
                                    .map(SuperValue::String)
                                    .collect(),
                            ),
                        ),
                        (
                            "accessedServers",
                            SuperValue::Array(
                                mr.get::<Vec<String>, _>("accessedServers")
                                    .into_iter()
                                    .map(SuperValue::String)
                                    .collect(),
                            ),
                        ),
                    ]);
                    members_by_org.entry(org_id).or_default().push(m_val);
                }

                let mut out = Vec::with_capacity(org_rows.len());
                for row in org_rows {
                    let id: String = row.get("id");
                    let members = members_by_org.remove(&id).unwrap_or_default();
                    let mut val = org_row_to_super(&row);
                    if let SuperValue::Object(ref mut map) = val {
                        map.insert("members".to_owned(), SuperValue::Array(members));
                    }
                    out.push(val);
                }

                Ok(TrpcOutput::Super(SuperValue::Array(out)))
            }
        });
    }

    // 3. organization.one
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("organization.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: OrgIdInput = parse_input(input)?;

                // Check membership first so non-members receive FORBIDDEN without leaking existence.
                let membership =
                    fetch_org_member_role(&svc, &session.user_id, &parsed.organization_id).await?;
                if membership.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not a member of this organization",
                    ));
                }

                let row = sqlx::query(&format!(
                    r#"SELECT {ORG_SELECT_COLS} FROM "organization" WHERE "id" = $1 LIMIT 1"#
                ))
                .bind(&parsed.organization_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                match row {
                    Some(r) => Ok(TrpcOutput::Super(org_row_to_super(&r))),
                    None => Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Organization not found",
                    )),
                }
            }
        });
    }

    // 4. organization.active
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("organization.active", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let Some(org_id) = session.active_organization_id.filter(|s| !s.is_empty()) else {
                    return Ok(TrpcOutput::Json(Value::Null));
                };

                let row = sqlx::query(&format!(
                    r#"
                    SELECT {ORG_SELECT_COLS}
                    FROM "organization" o
                    WHERE o."id" = $1
                      AND EXISTS (
                          SELECT 1 FROM "member" m
                          WHERE m."organization_id" = o."id" AND m."user_id" = $2
                      )
                    LIMIT 1
                    "#
                ))
                .bind(&org_id)
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                match row {
                    Some(r) => Ok(TrpcOutput::Super(org_row_to_super(&r))),
                    None => Ok(TrpcOutput::Json(Value::Null)),
                }
            }
        });
    }

    // 5. organization.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation_typed("organization.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: UpdateOrgInput = parse_input(input)?;
                let name = parsed.name.trim().to_owned();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("Organization name is required"));
                }

                // Membership check precedes existence check to prevent cross-org enumeration.
                let Some((role, owner_id)) =
                    fetch_org_member_role(&svc, &session.user_id, &parsed.organization_id).await?
                else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not a member of this organization",
                    ));
                };

                if owner_id != session.user_id && role != "owner" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the organization owner can update it",
                    ));
                }

                if let Some(Some(ref default_role)) = parsed.default_role {
                    if default_role.is_empty() {
                        return Err(TrpcError::bad_request("Default role must not be empty"));
                    }
                    if default_role == "owner" {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "Cannot set owner as the default role",
                        ));
                    }
                    if !matches!(default_role.as_str(), "admin" | "member") {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "Setting a custom role as default requires a valid enterprise license",
                        ));
                    }
                }

                let update_logo = parsed.logo.is_some();
                let logo_val = parsed.logo.flatten();
                let update_default_role = parsed.default_role.is_some();
                let default_role_val = parsed.default_role.flatten();

                let row = sqlx::query(&format!(
                    r#"
                    UPDATE "organization"
                    SET
                        "name" = $1,
                        "logo" = CASE WHEN $2 THEN $3 ELSE "logo" END,
                        "default_role" = CASE WHEN $4 THEN $5 ELSE "default_role" END
                    WHERE "id" = $6
                    RETURNING {ORG_SELECT_COLS}
                    "#
                ))
                .bind(&name)
                .bind(update_logo)
                .bind(logo_val)
                .bind(update_default_role)
                .bind(default_role_val)
                .bind(&parsed.organization_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(TrpcOutput::Super(org_row_to_super(&row)))
            }
        });
    }

    // 6. organization.updateSensitiveActionVerification
    {
        let svc = Arc::clone(&services);
        router.register_mutation("organization.updateSensitiveActionVerification", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: SensitiveActionInput = parse_input(input)?;

                let owner_id: Option<String> =
                    sqlx::query_scalar(r#"SELECT "owner_id" FROM "organization" WHERE "id" = $1"#)
                        .bind(&org_id)
                        .fetch_optional(&svc.pool)
                        .await
                        .map_err(map_db_err)?;

                if perms.role != "owner" && owner_id.as_deref() != Some(session.user_id.as_str()) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the organization owner can change this setting",
                    ));
                }

                sqlx::query(
                    r#"
                    UPDATE "organization"
                    SET "require_sensitive_action_verification" = $1
                    WHERE "id" = $2
                    "#,
                )
                .bind(parsed.enabled)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 7. organization.updateSignInRequirement
    {
        let svc = Arc::clone(&services);
        router.register_mutation("organization.updateSignInRequirement", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let api_key = is_api_key_request(&ctx);
                require_sensitive_verification(&svc, &session.session_id, api_key).await?;
                let parsed: SignInRequirementInput = parse_input(input)?;

                if !matches!(parsed.requirement.as_str(), "none" | "two_factor" | "passkey") {
                    return Err(TrpcError::bad_request("Invalid sign-in requirement"));
                }

                let owner_id: Option<String> =
                    sqlx::query_scalar(r#"SELECT "owner_id" FROM "organization" WHERE "id" = $1"#)
                        .bind(&org_id)
                        .fetch_optional(&svc.pool)
                        .await
                        .map_err(map_db_err)?;

                if perms.role != "owner" && owner_id.as_deref() != Some(session.user_id.as_str()) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the organization owner can change this setting",
                    ));
                }

                // Prevent owner from locking themselves out.
                if parsed.requirement == "two_factor" && !session.two_factor_enabled {
                    let has_pw: bool = sqlx::query_scalar(
                        r#"
                        SELECT EXISTS (
                            SELECT 1 FROM "account"
                            WHERE "user_id" = $1 AND "provider_id" = 'credential' AND "password" IS NOT NULL AND "password" <> ''
                        )
                        "#,
                    )
                    .bind(&session.user_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                    let enforce_sso = is_sso_enforced(&svc.pool).await?;
                    if has_pw && !enforce_sso {
                        return Err(TrpcError::bad_request(
                            "Enable two-factor authentication on your account first.",
                        ));
                    }
                } else if parsed.requirement == "passkey" {
                    let sess_row = if api_key {
                        None
                    } else {
                        sqlx::query(
                            r#"SELECT "auth_method", "auth_provider_id" FROM "session" WHERE "id" = $1 LIMIT 1"#,
                        )
                        .bind(&session.session_id)
                        .fetch_optional(&svc.pool)
                        .await
                        .map_err(map_db_err)?
                    };

                    let auth_method: Option<String> =
                        sess_row.as_ref().and_then(|r| r.get("auth_method"));
                    let auth_provider_id: Option<String> =
                        sess_row.as_ref().and_then(|r| r.get("auth_provider_id"));

                    let satisfies_passkey = if auth_method.as_deref() == Some("passkey") {
                        true
                    } else if auth_method.as_deref() == Some("sso") {
                        if let Some(pid) = auth_provider_id {
                            let sso_org: Option<Option<String>> = sqlx::query_scalar(
                                r#"SELECT "organization_id" FROM "sso_provider" WHERE "provider_id" = $1 LIMIT 1"#,
                            )
                            .bind(&pid)
                            .fetch_optional(&svc.pool)
                            .await
                            .map_err(map_db_err)?;
                            sso_org.flatten().as_deref() == Some(org_id.as_str())
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if !satisfies_passkey {
                        return Err(TrpcError::bad_request(
                            "Sign in with a passkey or with this organization's SSO first.",
                        ));
                    }
                }

                sqlx::query(
                    r#"UPDATE "organization" SET "sign_in_requirement" = $1 WHERE "id" = $2"#,
                )
                .bind(&parsed.requirement)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 8. organization.signInCompliance
    {
        let svc = Arc::clone(&services);
        router.register_query("organization.signInCompliance", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "read")?;
                let enforce_sso = is_sso_enforced(&svc.pool).await?;

                let members = sqlx::query(
                    r#"
                    SELECT m."user_id", u."email", COALESCE(u."two_factor_enabled", false) AS two_factor_enabled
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

                let user_ids: Vec<String> = members.iter().map(|r| r.get("user_id")).collect();
                if user_ids.is_empty() {
                    return Ok(Value::Array(Vec::new()));
                }

                let accounts = sqlx::query(
                    r#"
                    SELECT "user_id", "provider_id", "password"
                    FROM "account"
                    WHERE "user_id" = ANY($1)
                    "#,
                )
                .bind(&user_ids)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let passkey_rows: Vec<String> = sqlx::query_scalar(
                    r#"SELECT DISTINCT "user_id" FROM "passkey" WHERE "user_id" = ANY($1)"#,
                )
                .bind(&user_ids)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;
                let passkey_users: HashSet<String> = passkey_rows.into_iter().collect();

                let sso_providers: Vec<String> = sqlx::query_scalar(
                    r#"SELECT "provider_id" FROM "sso_provider" WHERE "organization_id" = $1"#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;
                let sso_set: HashSet<String> = sso_providers.into_iter().collect();

                let api_key_rows = sqlx::query(
                    r#"
                    SELECT k."reference_id", k."metadata", k."enabled", k."expires_at"
                    FROM "apikey" k
                    WHERE k."reference_id" = ANY($1)
                    "#,
                )
                .bind(&user_ids)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let now = Utc::now().naive_utc();
                let mut key_counts: HashMap<String, usize> = HashMap::new();
                for k in api_key_rows {
                    let enabled: Option<bool> = k.get("enabled");
                    if enabled == Some(false) {
                        continue;
                    }
                    let expires_at: Option<NaiveDateTime> = k.get("expires_at");
                    if expires_at.is_some_and(|exp| exp < now) {
                        continue;
                    }
                    let metadata: Option<String> = k.get("metadata");
                    let matches_org = metadata
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                        .and_then(|v| v.get("organizationId").and_then(Value::as_str).map(str::to_owned))
                        .as_deref()
                        == Some(org_id.as_str());
                    if matches_org {
                        let ref_id: String = k.get("reference_id");
                        *key_counts.entry(ref_id).or_default() += 1;
                    }
                }

                let mut result = Vec::with_capacity(members.len());
                for m in members {
                    let uid: String = m.get("user_id");
                    let email: String = m.get("email");
                    let two_factor_enabled: bool = m.get("two_factor_enabled");
                    let mut has_password_account = false;
                    let mut has_org_sso = false;
                    for a in &accounts {
                        if a.get::<String, _>("user_id") != uid {
                            continue;
                        }
                        let provider_id: String = a.get("provider_id");
                        let pw: Option<String> = a.get("password");
                        if provider_id == "credential" && pw.is_some_and(|p| !p.is_empty()) {
                            has_password_account = true;
                        }
                        if sso_set.contains(&provider_id) {
                            has_org_sso = true;
                        }
                    }
                    let has_password = has_password_account && !enforce_sso;
                    let has_passkey = passkey_users.contains(&uid);
                    let api_keys_count = key_counts.get(&uid).copied().unwrap_or(0);

                    result.push(json!({
                        "userId": uid,
                        "email": email,
                        "hasPasswordAccount": has_password_account,
                        "hasPassword": has_password,
                        "hasPasskey": has_passkey,
                        "hasOrgSso": has_org_sso,
                        "twoFactorEnabled": two_factor_enabled,
                        "meetsTwoFactor": two_factor_enabled || !has_password,
                        "meetsPasskey": has_passkey || has_org_sso,
                        "apiKeysCount": api_keys_count,
                    }));
                }

                Ok(Value::Array(result))
            }
        });
    }

    // 9. organization.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation_typed("organization.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: OrgIdInput = parse_input(input)?;

                // Membership check precedes existence check to prevent cross-org disclosure.
                let Some((role, owner_id)) =
                    fetch_org_member_role(&svc, &session.user_id, &parsed.organization_id).await?
                else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not a member of this organization",
                    ));
                };

                if owner_id != session.user_id && role != "owner" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the organization owner can delete it",
                    ));
                }

                let membership_count: i64 = sqlx::query_scalar(
                    r#"SELECT count(*) FROM "member" WHERE "user_id" = $1"#,
                )
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if membership_count <= 1 {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You can't delete your only organization",
                    ));
                }

                let cloud_server_count: i64 = sqlx::query_scalar(
                    r#"SELECT count(*) FROM "cloud_server" WHERE "organizationId" = $1"#,
                )
                .bind(&parsed.organization_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if cloud_server_count > 0 {
                    return Err(TrpcError::bad_request(
                        "Delete the cloud servers of this organization first",
                    ));
                }

                let deleted = sqlx::query(&format!(
                    r#"DELETE FROM "organization" WHERE "id" = $1 RETURNING {ORG_SELECT_COLS}"#
                ))
                .bind(&parsed.organization_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                match deleted {
                    Some(row) => Ok(TrpcOutput::Super(org_row_to_super(&row))),
                    None => Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Organization not found",
                    )),
                }
            }
        });
    }

    // 10. organization.inviteMember
    {
        let svc = Arc::clone(&services);
        router.register_mutation_typed("organization.inviteMember", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: InviteMemberInput = parse_input(input)?;

                let email = parsed.email.trim().to_lowercase();
                if !is_valid_email(&email) {
                    return Err(TrpcError::bad_request("Please enter a valid email address"));
                }
                if parsed.role.is_empty() {
                    return Err(TrpcError::bad_request("Role is required"));
                }
                if parsed.role == "owner" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Cannot invite a user with the owner role",
                    ));
                }
                if parsed.role == "admin" && perms.role != "owner" && perms.role != "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only owners and admins can invite a user as admin",
                    ));
                }
                if !matches!(parsed.role.as_str(), "admin" | "member") {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        format!("Role \"{}\" not found", parsed.role),
                    ));
                }

                let already_member: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (
                        SELECT 1 FROM "member" m
                        INNER JOIN "user" u ON u."id" = m."user_id"
                        WHERE m."organization_id" = $1 AND lower(u."email") = $2
                    )
                    "#,
                )
                .bind(&org_id)
                .bind(&email)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if already_member {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Conflict,
                        "User is already a member of this organization",
                    ));
                }

                let pending_exists: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (
                        SELECT 1 FROM "invitation"
                        WHERE "organization_id" = $1 AND lower("email") = $2 AND "status" = 'pending'
                    )
                    "#,
                )
                .bind(&org_id)
                .bind(&email)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if pending_exists {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Conflict,
                        "An invitation has already been sent to this email",
                    ));
                }

                let inv_id = generate_id();
                let expires_at = (Utc::now() + Duration::hours(48)).naive_utc();
                let row = sqlx::query(
                    r#"
                    INSERT INTO "invitation" (
                        "id", "organization_id", "email", "role", "status", "expires_at", "inviter_id"
                    )
                    VALUES ($1, $2, $3, $4, 'pending', $5, $6)
                    RETURNING "id", "organization_id", "email", "role", "status", "expires_at", "inviter_id", "team_id", "created_at"
                    "#,
                )
                .bind(&inv_id)
                .bind(&org_id)
                .bind(&email)
                .bind(&parsed.role)
                .bind(expires_at)
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(TrpcOutput::Super(invitation_row_to_super(&row)))
            }
        });
    }

    // 11. organization.allInvitations
    {
        let svc = Arc::clone(&services);
        router.register_query_typed("organization.allInvitations", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "create")?;

                let rows = sqlx::query(
                    r#"
                    SELECT "id", "organization_id", "email", "role", "status", "expires_at", "inviter_id", "team_id", "created_at"
                    FROM "invitation"
                    WHERE "organization_id" = $1
                    ORDER BY "status" DESC, "expires_at" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(TrpcOutput::Super(SuperValue::Array(
                    rows.iter().map(invitation_row_to_super).collect(),
                )))
            }
        });
    }

    // 12. organization.removeInvitation
    {
        let svc = Arc::clone(&services);
        router.register_mutation("organization.removeInvitation", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: RemoveInvitationInput = parse_input(input)?;

                let inv_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organization_id" FROM "invitation" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&parsed.invitation_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(inv_org) = inv_org else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Invitation not found",
                    ));
                };

                if inv_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to remove this invitation",
                    ));
                }

                sqlx::query(r#"DELETE FROM "invitation" WHERE "id" = $1 AND "organization_id" = $2"#)
                    .bind(&parsed.invitation_id)
                    .bind(&org_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(json!({ "success": true }))
            }
        });
    }

    // 13. organization.updateMemberRole
    {
        let svc = Arc::clone(&services);
        router.register_mutation("organization.updateMemberRole", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "update")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: UpdateMemberRoleInput = parse_input(input)?;

                if parsed.role.is_empty() {
                    return Err(TrpcError::bad_request("Role is required"));
                }

                let target = sqlx::query(
                    r#"SELECT "id", "organization_id", "user_id", "role" FROM "member" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&parsed.member_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(target) = target else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Member not found"));
                };

                let target_org: String = target.get("organization_id");
                let target_user_id: String = target.get("user_id");
                let target_role: String = target.get("role");

                if target_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to update this member's role",
                    ));
                }

                if target_user_id == session.user_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You cannot change your own role",
                    ));
                }

                if target_role == "owner" || parsed.role == "owner" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "The owner role is nontransferable",
                    ));
                }

                if perms.role == "admin" && target_role == "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the organization owner can change admin roles. Admins can only modify member roles.",
                    ));
                }

                if !matches!(parsed.role.as_str(), "admin" | "member") {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        format!("Custom role \"{}\" not found", parsed.role),
                    ));
                }

                sqlx::query(
                    r#"UPDATE "member" SET "role" = $1 WHERE "id" = $2 AND "organization_id" = $3"#,
                )
                .bind(&parsed.role)
                .bind(&parsed.member_id)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 14. organization.setDefault
    {
        let svc = Arc::clone(&services);
        router.register_mutation("organization.setDefault", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let parsed: OrgIdInput = parse_input(input)?;
                if parsed.organization_id.is_empty() {
                    return Err(TrpcError::bad_request("Organization ID is required"));
                }

                let membership =
                    fetch_org_member_role(&svc, &session.user_id, &parsed.organization_id).await?;
                if membership.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not a member of this organization",
                    ));
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                sqlx::query(r#"UPDATE "member" SET "is_default" = false WHERE "user_id" = $1"#)
                    .bind(&session.user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                sqlx::query(
                    r#"UPDATE "member" SET "is_default" = true WHERE "organization_id" = $1 AND "user_id" = $2"#,
                )
                .bind(&parsed.organization_id)
                .bind(&session.user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({ "success": true }))
            }
        });
    }
}
