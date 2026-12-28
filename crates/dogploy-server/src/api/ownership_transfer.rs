//! Port of upstream `ownershipTransfer` tRPC router (7 procedures).

use std::sync::Arc;

use chrono::{Duration, NaiveDateTime, Utc};
use dogploy_auth::verify_password;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    generate_id, is_api_key_request, map_db_err, parse_input, require_sensitive_verification,
    require_session, resolve_instance_owner_id, AppServices,
};

const OWNERSHIP_TRANSFER_TTL_HOURS: i64 = 48;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOwnershipTransferInput {
    email: String,
    password: String,
}

async fn require_instance_owner(services: &AppServices, user_id: &str) -> Result<String, TrpcError> {
    let owner_id = resolve_instance_owner_id(&services.pool).await?;
    if owner_id.as_deref() != Some(user_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only the instance owner can perform this action",
        ));
    }
    Ok(user_id.to_owned())
}

async fn ensure_settings_row(services: &AppServices) -> Result<String, TrpcError> {
    let existing: Option<String> = sqlx::query_scalar(
        r#"SELECT "id" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
    )
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    if let Some(id) = existing {
        return Ok(id);
    }

    let id = generate_id();
    let now = Utc::now().naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "webServerSettings" ("id", "created_at", "updated_at")
        VALUES ($1, $2, $2)
        "#,
    )
    .bind(&id)
    .bind(now)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    Ok(id)
}

async fn find_owned_orgs(services: &AppServices, owner_id: &str) -> Result<Vec<Value>, TrpcError> {
    let rows = sqlx::query(
        r#"SELECT "id", "name" FROM "organization" WHERE "owner_id" = $1 ORDER BY "created_at" ASC"#,
    )
    .bind(owner_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    Ok(rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
            })
        })
        .collect())
}

async fn find_active_pending(
    services: &AppServices,
) -> Result<Option<(String, NaiveDateTime)>, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT "pendingOwnerId", "pendingOwnerExpiresAt"
        FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };

    let pending_id: Option<String> = row.get("pendingOwnerId");
    let expires_at: Option<NaiveDateTime> = row.get("pendingOwnerExpiresAt");
    match (pending_id, expires_at) {
        (Some(id), Some(exp)) if exp > Utc::now().naive_utc() => Ok(Some((id, exp))),
        _ => Ok(None),
    }
}

async fn fetch_user_summary(
    services: &AppServices,
    user_id: &str,
) -> Result<Option<Value>, TrpcError> {
    let row = sqlx::query(
        r#"SELECT "id", "email", "firstName", "lastName" FROM "user" WHERE "id" = $1 LIMIT 1"#,
    )
    .bind(user_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    Ok(row.map(|r| {
        json!({
            "id": r.get::<String, _>("id"),
            "email": r.get::<String, _>("email"),
            "firstName": r.get::<Option<String>, _>("firstName"),
            "lastName": r.get::<Option<String>, _>("lastName"),
        })
    }))
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. ownershipTransfer.status
    {
        let svc = Arc::clone(&services);
        router.register_query("ownershipTransfer.status", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let owner_id = resolve_instance_owner_id(&svc.pool).await?;
                if owner_id.as_deref() != Some(session.user_id.as_str()) {
                    return Ok(json!({
                        "isInstanceOwner": false,
                        "ownedOrganizations": [],
                        "pending": null,
                    }));
                }

                let owned = find_owned_orgs(&svc, &session.user_id).await?;
                let pending = match find_active_pending(&svc).await? {
                    Some((to_user_id, expires_at)) => fetch_user_summary(&svc, &to_user_id)
                        .await?
                        .map(|to_user| {
                            json!({
                                "toUser": to_user,
                                "expiresAt": expires_at.and_utc().to_rfc3339(),
                            })
                        }),
                    None => None,
                };

                Ok(json!({
                    "isInstanceOwner": true,
                    "ownedOrganizations": owned,
                    "pending": pending,
                }))
            }
        });
    }

    // 2. ownershipTransfer.recipients
    {
        let svc = Arc::clone(&services);
        router.register_query("ownershipTransfer.recipients", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_instance_owner(&svc, &session.user_id).await?;

                let rows = sqlx::query(
                    r#"
                    SELECT DISTINCT u."id", u."email", u."firstName", u."lastName"
                    FROM "member" m
                    INNER JOIN "user" u ON u."id" = m."user_id"
                    INNER JOIN "organization" o ON o."id" = m."organization_id"
                    WHERE o."owner_id" = $1
                      AND u."id" <> $1
                      AND (u."banned" IS NULL OR u."banned" = false)
                    ORDER BY u."email" ASC
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let list: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "id": r.get::<String, _>("id"),
                            "email": r.get::<String, _>("email"),
                            "firstName": r.get::<Option<String>, _>("firstName"),
                            "lastName": r.get::<Option<String>, _>("lastName"),
                        })
                    })
                    .collect();

                Ok(Value::Array(list))
            }
        });
    }

    // 3. ownershipTransfer.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("ownershipTransfer.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_instance_owner(&svc, &session.user_id).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let parsed: CreateOwnershipTransferInput = parse_input(input)?;
                let email = parsed.email.trim().to_lowercase();
                if email.is_empty() {
                    return Err(TrpcError::bad_request("Email is required"));
                }

                // Verify caller's credential password.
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
                    return Err(TrpcError::bad_request(
                        "Your account has no password. Run the transfer-ownership command on the server instead.",
                    ));
                };

                if !verify_password(&parsed.password, &hash) {
                    return Err(TrpcError::bad_request("The password is incorrect"));
                }

                // Find target recipient by email (case-insensitive).
                let target = sqlx::query(
                    r#"
                    SELECT "id", "email", "firstName", "lastName", COALESCE("banned", false) AS banned
                    FROM "user"
                    WHERE lower("email") = $1
                    LIMIT 1
                    "#,
                )
                .bind(&email)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "No user found with that email. Invite them to an organization first.",
                    )
                })?;

                let target_id: String = target.get("id");
                let target_banned: bool = target.get("banned");

                if target_id == session.user_id {
                    return Err(TrpcError::bad_request("You already own this instance"));
                }
                if target_banned {
                    return Err(TrpcError::bad_request("This user is deactivated"));
                }

                // Verify target belongs to at least one organization owned by caller.
                let is_member: bool = sqlx::query_scalar(
                    r#"
                    SELECT EXISTS (
                        SELECT 1
                        FROM "member" m
                        INNER JOIN "organization" o ON o."id" = m."organization_id"
                        WHERE m."user_id" = $1 AND o."owner_id" = $2
                    )
                    "#,
                )
                .bind(&target_id)
                .bind(&session.user_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if !is_member {
                    return Err(TrpcError::new(
                        TrpcErrorCode::BadRequest,
                        "This user isn't a member of any organization you own.",
                    ));
                }

                let settings_id = ensure_settings_row(&svc).await?;
                let expires_at = Utc::now().naive_utc() + Duration::hours(OWNERSHIP_TRANSFER_TTL_HOURS);

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let locked = sqlx::query(
                    r#"SELECT "instanceOwnerId" FROM "webServerSettings" WHERE "id" = $1 FOR UPDATE"#,
                )
                .bind(&settings_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let locked_owner: Option<String> = locked.get("instanceOwnerId");
                if let Some(ref lo) = locked_owner {
                    if lo != &session.user_id {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "Only the instance owner can transfer ownership",
                        ));
                    }
                }

                sqlx::query(
                    r#"
                    UPDATE "webServerSettings"
                    SET "instanceOwnerId" = COALESCE("instanceOwnerId", $1),
                        "pendingOwnerId" = $2,
                        "pendingOwnerExpiresAt" = $3,
                        "updated_at" = NOW()
                    WHERE "id" = $4
                    "#,
                )
                .bind(&session.user_id)
                .bind(&target_id)
                .bind(expires_at)
                .bind(&settings_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "toUser": {
                        "id": target_id,
                        "email": target.get::<String, _>("email"),
                        "firstName": target.get::<Option<String>, _>("firstName"),
                        "lastName": target.get::<Option<String>, _>("lastName"),
                    },
                    "expiresAt": expires_at.and_utc().to_rfc3339(),
                }))
            }
        });
    }

    // 4. ownershipTransfer.cancel
    {
        let svc = Arc::clone(&services);
        router.register_mutation("ownershipTransfer.cancel", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_instance_owner(&svc, &session.user_id).await?;

                let result = sqlx::query(
                    r#"
                    UPDATE "webServerSettings"
                    SET "pendingOwnerId" = NULL,
                        "pendingOwnerExpiresAt" = NULL,
                        "updated_at" = NOW()
                    WHERE "pendingOwnerId" IS NOT NULL
                    "#,
                )
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if result.rows_affected() == 0 {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "No pending ownership transfer found",
                    ));
                }

                Ok(Value::Bool(true))
            }
        });
    }

    // 5. ownershipTransfer.incoming
    {
        let svc = Arc::clone(&services);
        router.register_query("ownershipTransfer.incoming", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let Some((to_user_id, expires_at)) = find_active_pending(&svc).await? else {
                    return Ok(Value::Null);
                };
                if to_user_id != session.user_id {
                    return Ok(Value::Null);
                }

                let Some(from_user_id) = resolve_instance_owner_id(&svc.pool).await? else {
                    return Ok(Value::Null);
                };
                let Some(from_user) = fetch_user_summary(&svc, &from_user_id).await? else {
                    return Ok(Value::Null);
                };
                let orgs = find_owned_orgs(&svc, &from_user_id).await?;

                Ok(json!({
                    "fromUser": from_user,
                    "expiresAt": expires_at.and_utc().to_rfc3339(),
                    "organizations": orgs,
                }))
            }
        });
    }

    // 6. ownershipTransfer.accept
    {
        let svc = Arc::clone(&services);
        router.register_mutation("ownershipTransfer.accept", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let row = sqlx::query(
                    r#"
                    SELECT "id", "instanceOwnerId", "pendingOwnerId", "pendingOwnerExpiresAt"
                    FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    FOR UPDATE
                    "#,
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::bad_request("There is no pending ownership transfer for you")
                })?;

                let settings_id: String = row.get("id");
                let from_user_id: Option<String> = row.get("instanceOwnerId");
                let pending_id: Option<String> = row.get("pendingOwnerId");
                let expires_at: Option<NaiveDateTime> = row.get("pendingOwnerExpiresAt");

                if pending_id.as_deref() != Some(session.user_id.as_str()) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "There is no pending ownership transfer for you",
                    ));
                }
                match expires_at {
                    Some(exp) if exp > Utc::now().naive_utc() => {}
                    _ => {
                        return Err(TrpcError::bad_request(
                            "This ownership transfer has expired",
                        ));
                    }
                }

                let from_user_id = from_user_id
                    .ok_or_else(|| TrpcError::bad_request("This instance has no owner"))?;
                let to_user_id = session.user_id.clone();

                let org_rows = sqlx::query(
                    r#"SELECT "id" FROM "organization" WHERE "owner_id" = $1"#,
                )
                .bind(&from_user_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let org_ids: Vec<String> = org_rows.into_iter().map(|r| r.get("id")).collect();

                if !org_ids.is_empty() {
                    sqlx::query(
                        r#"UPDATE "organization" SET "owner_id" = $1 WHERE "id" = ANY($2)"#,
                    )
                    .bind(&to_user_id)
                    .bind(&org_ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    // Promote target member to owner (or insert membership if missing).
                    let updated = sqlx::query(
                        r#"
                        UPDATE "member"
                        SET "role" = 'owner'
                        WHERE "user_id" = $1 AND "organization_id" = ANY($2)
                        RETURNING "organization_id"
                        "#,
                    )
                    .bind(&to_user_id)
                    .bind(&org_ids)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    let updated_org_ids: std::collections::HashSet<String> = updated
                        .into_iter()
                        .map(|r| r.get("organization_id"))
                        .collect();

                    let now = Utc::now().naive_utc();
                    for org_id in &org_ids {
                        if !updated_org_ids.contains(org_id) {
                            sqlx::query(
                                r#"
                                INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at")
                                VALUES ($1, $2, $3, 'owner', $4)
                                "#,
                            )
                            .bind(generate_id())
                            .bind(org_id)
                            .bind(&to_user_id)
                            .bind(now)
                            .execute(&mut *tx)
                            .await
                            .map_err(map_db_err)?;
                        }
                    }

                    // Demote previous owner from owner -> admin atomically.
                    sqlx::query(
                        r#"
                        UPDATE "member"
                        SET "role" = 'admin'
                        WHERE "user_id" = $1 AND "organization_id" = ANY($2)
                        "#,
                    )
                    .bind(&from_user_id)
                    .bind(&org_ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    // Reassign git providers and pending invitations within transferred orgs.
                    sqlx::query(
                        r#"
                        UPDATE "git_provider"
                        SET "userId" = $1
                        WHERE "userId" = $2 AND "organizationId" = ANY($3)
                        "#,
                    )
                    .bind(&to_user_id)
                    .bind(&from_user_id)
                    .bind(&org_ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    sqlx::query(
                        r#"
                        UPDATE "invitation"
                        SET "inviter_id" = $1
                        WHERE "inviter_id" = $2
                          AND "status" = 'pending'
                          AND "organization_id" = ANY($3)
                        "#,
                    )
                    .bind(&to_user_id)
                    .bind(&from_user_id)
                    .bind(&org_ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }

                sqlx::query(r#"UPDATE "backup" SET "userId" = $1 WHERE "userId" = $2"#)
                    .bind(&to_user_id)
                    .bind(&from_user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    UPDATE "webServerSettings"
                    SET "instanceOwnerId" = $1,
                        "pendingOwnerId" = NULL,
                        "pendingOwnerExpiresAt" = NULL,
                        "updated_at" = NOW()
                    WHERE "id" = $2
                    "#,
                )
                .bind(&to_user_id)
                .bind(&settings_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "organizationsTransferred": org_ids.len(),
                }))
            }
        });
    }

    // 7. ownershipTransfer.decline
    {
        let svc = Arc::clone(&services);
        router.register_mutation("ownershipTransfer.decline", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let session = require_session(&ctx)?;
                let result = sqlx::query(
                    r#"
                    UPDATE "webServerSettings"
                    SET "pendingOwnerId" = NULL,
                        "pendingOwnerExpiresAt" = NULL,
                        "updated_at" = NOW()
                    WHERE "pendingOwnerId" = $1
                    "#,
                )
                .bind(&session.user_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if result.rows_affected() == 0 {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "No pending ownership transfer found",
                    ));
                }

                Ok(Value::Bool(true))
            }
        });
    }
}
