//! PostgreSQL queries matching Dokploy's upstream Drizzle schema (`0228_snapshot.json`).

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Row};

use crate::cookie::{generate_id, generate_token, hash_api_key, SESSION_TTL_SECONDS};
use crate::password::{dummy_verify_password, hash_password, verify_password};
use crate::{AuthError, AuthSession};

/// Fixed 64-bit advisory lock key preventing concurrent first-owner onboarding races.
const ONBOARDING_LOCK_KEY: i64 = 7_419_528_301_928_111;

/// Full session payload returned by `GET /api/auth/get-session`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionPayload {
    pub session: SessionDto,
    pub user: UserDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionDto {
    pub id: String,
    pub user_id: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub active_organization_id: Option<String>,
    pub impersonated_by: Option<String>,
    pub auth_method: Option<String>,
    pub auth_provider_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UserDto {
    pub id: String,
    pub name: String,
    pub last_name: String,
    pub email: String,
    pub email_verified: bool,
    pub image: Option<String>,
    pub role: String,
    pub two_factor_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OrganizationDto {
    pub id: String,
    pub name: String,
    pub slug: Option<String>,
    pub logo: Option<String>,
    pub created_at: DateTime<Utc>,
    pub metadata: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CreatedAuthSession {
    pub token: String,
    pub user: UserDto,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedSessionRecord {
    pub auth_session: AuthSession,
    pub payload: SessionPayload,
}

fn to_utc(ts: NaiveDateTime) -> DateTime<Utc> {
    DateTime::from_naive_utc_and_offset(ts, Utc)
}

/// Resolves an unexpired session row by its raw token, enforcing user deactivation and ban state.
pub(crate) async fn find_session_by_token(
    pool: &PgPool,
    token: &str,
) -> Result<Option<ResolvedSessionRecord>, AuthError> {
    let now = Utc::now().naive_utc();
    let row = sqlx::query(
        r#"
        SELECT
            s."id" AS session_id,
            s."token" AS session_token,
            s."expires_at" AS session_expires_at,
            s."created_at" AS session_created_at,
            s."updated_at" AS session_updated_at,
            s."active_organization_id" AS session_active_org_id,
            s."impersonated_by" AS session_impersonated_by,
            s."auth_method" AS session_auth_method,
            s."auth_provider_id" AS session_auth_provider_id,
            u."id" AS user_id,
            u."firstName" AS user_first_name,
            u."lastName" AS user_last_name,
            u."email" AS user_email,
            u."email_verified" AS user_email_verified,
            u."image" AS user_image,
            COALESCE(u."two_factor_enabled", false) AS user_two_factor_enabled,
            COALESCE(u."created_at", u."updated_at") AS user_created_at,
            u."updated_at" AS user_updated_at,
            m."organization_id" AS member_org_id,
            COALESCE(m."role", 'member') AS effective_role
        FROM "session" s
        INNER JOIN "user" u ON u."id" = s."user_id"
        LEFT JOIN LATERAL (
            SELECT m1."organization_id", m1."role"
            FROM "member" m1
            WHERE m1."user_id" = u."id"
              AND (
                  s."active_organization_id" IS NULL
                  OR m1."organization_id" = s."active_organization_id"
              )
            ORDER BY m1."is_default" DESC, m1."created_at" DESC
            LIMIT 1
        ) m ON true
        WHERE s."token" = $1
          AND s."expires_at" > $2
          AND u."deactivatedAt" IS NULL
          AND (u."banned" IS NOT TRUE OR (u."ban_expires" IS NOT NULL AND u."ban_expires" <= $2))
        LIMIT 1
        "#,
    )
    .bind(token)
    .bind(now)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let session_id: String = row.get("session_id");
    let session_token: String = row.get("session_token");
    let expires_at = to_utc(row.get::<NaiveDateTime, _>("session_expires_at"));
    let session_created_at = to_utc(row.get::<NaiveDateTime, _>("session_created_at"));
    let session_updated_at = to_utc(row.get::<NaiveDateTime, _>("session_updated_at"));
    let active_organization_id: Option<String> = row.get("member_org_id");
    let impersonated_by: Option<String> = row.get("session_impersonated_by");
    let auth_method: Option<String> = row.get("session_auth_method");
    let auth_provider_id: Option<String> = row.get("session_auth_provider_id");

    let user_id: String = row.get("user_id");
    let name: String = row.get("user_first_name");
    let last_name: String = row.get("user_last_name");
    let email: String = row.get("user_email");
    let email_verified: bool = row.get("user_email_verified");
    let image: Option<String> = row.get("user_image");
    let two_factor_enabled: bool = row.get("user_two_factor_enabled");
    let user_created_at = to_utc(row.get::<NaiveDateTime, _>("user_created_at"));
    let user_updated_at = to_utc(row.get::<NaiveDateTime, _>("user_updated_at"));
    let role: String = row.get("effective_role");

    let auth_session = AuthSession {
        session_id: session_id.clone(),
        user_id: user_id.clone(),
        email: email.clone(),
        name: name.clone(),
        role: role.clone(),
        active_organization_id: active_organization_id.clone(),
        two_factor_enabled,
        expires_at,
    };

    let payload = SessionPayload {
        session: SessionDto {
            id: session_id,
            user_id: user_id.clone(),
            token: session_token,
            expires_at,
            created_at: session_created_at,
            updated_at: session_updated_at,
            active_organization_id,
            impersonated_by,
            auth_method,
            auth_provider_id,
        },
        user: UserDto {
            id: user_id,
            name,
            last_name,
            email,
            email_verified,
            image,
            role,
            two_factor_enabled,
            created_at: user_created_at,
            updated_at: user_updated_at,
        },
    };

    Ok(Some(ResolvedSessionRecord {
        auth_session,
        payload,
    }))
}

/// Resolves an `x-api-key` credential by SHA-256 base64url (unpadded) hash.
///
/// Mirrors Dokploy's `resolveRequest`: rejects disabled, expired, deactivated,
/// banned, or organization-unbound keys.
pub(crate) async fn find_session_by_api_key(
    pool: &PgPool,
    raw_key: &str,
) -> Result<Option<AuthSession>, AuthError> {
    if raw_key.trim().is_empty() {
        return Ok(None);
    }
    let key_hash = hash_api_key(raw_key);
    let now = Utc::now().naive_utc();

    let row = sqlx::query(
        r#"
        SELECT
            k."id" AS key_id,
            k."expires_at" AS key_expires_at,
            k."metadata" AS key_metadata,
            u."id" AS user_id,
            u."email" AS user_email,
            u."firstName" AS user_first_name,
            COALESCE(u."two_factor_enabled", false) AS user_two_factor_enabled
        FROM "apikey" k
        INNER JOIN "user" u ON u."id" = k."reference_id"
        WHERE k."key" = $1
          AND COALESCE(k."enabled", true) = true
          AND (k."expires_at" IS NULL OR k."expires_at" > $2)
          AND u."deactivatedAt" IS NULL
          AND (u."banned" IS NOT TRUE OR (u."ban_expires" IS NOT NULL AND u."ban_expires" <= $2))
        LIMIT 1
        "#,
    )
    .bind(&key_hash)
    .bind(now)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let metadata_str: Option<String> = row.get("key_metadata");
    let Some(organization_id) = metadata_str
        .as_deref()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|v| v.get("organizationId").and_then(|o| o.as_str()).map(str::to_owned))
        .filter(|id| !id.is_empty())
    else {
        return Ok(None);
    };

    let user_id: String = row.get("user_id");
    let member_role: Option<String> = sqlx::query_scalar(
        r#"
        SELECT "role" FROM "member"
        WHERE "user_id" = $1 AND "organization_id" = $2
        LIMIT 1
        "#,
    )
    .bind(&user_id)
    .bind(&organization_id)
    .fetch_optional(pool)
    .await?;

    let Some(role) = member_role else {
        return Ok(None);
    };

    let key_expires_at: Option<NaiveDateTime> = row.get("key_expires_at");
    let expires_at = to_utc(key_expires_at.unwrap_or(now + Duration::days(3650)));

    Ok(Some(AuthSession {
        session_id: row.get("key_id"),
        user_id,
        email: row.get("user_email"),
        name: row.get("user_first_name"),
        role,
        active_organization_id: Some(organization_id),
        two_factor_enabled: row.get("user_two_factor_enabled"),
        expires_at,
    }))
}

pub(crate) async fn is_sso_enforced(pool: &PgPool) -> Result<bool, AuthError> {
    let enforced: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT "enforceSSO" FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await?;
    Ok(enforced.unwrap_or(false))
}

async fn is_instance_initialized<'e, E>(executor: E) -> Result<bool, AuthError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let exists: bool = sqlx::query_scalar(
        r#"
        SELECT (
            EXISTS (SELECT 1 FROM "member" WHERE "role" = 'owner')
            OR EXISTS (SELECT 1 FROM "user")
            OR EXISTS (SELECT 1 FROM "webServerSettings" WHERE "instanceOwnerId" IS NOT NULL)
        )
        "#,
    )
    .fetch_one(executor)
    .await?;
    Ok(exists)
}

/// Creates the initial self-hosted instance owner, default organization, membership,
/// `credential` account row, and initial session atomically.
pub(crate) async fn sign_up_first_owner(
    pool: &PgPool,
    email: &str,
    password: String,
    first_name: &str,
    last_name: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> Result<CreatedAuthSession, AuthError> {
    if is_sso_enforced(pool).await? {
        return Err(AuthError::SsoEnforced);
    }
    if is_instance_initialized(pool).await? {
        return Err(AuthError::RegistrationDisabled);
    }

    // Hash before opening the transaction so we do not hold the advisory lock during bcrypt.
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| AuthError::PasswordHash)??;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ONBOARDING_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let sso_enforced: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT "enforceSSO" FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(&mut *tx)
    .await?;
    if sso_enforced.unwrap_or(false) {
        return Err(AuthError::SsoEnforced);
    }

    if is_instance_initialized(&mut *tx).await? {
        return Err(AuthError::RegistrationDisabled);
    }

    let now_utc = Utc::now();
    let now = now_utc.naive_utc();
    let user_id = generate_id();
    let account_id = generate_id();
    let org_id = generate_id();
    let member_id = generate_id();
    let session_id = generate_id();
    let token = generate_token();
    let expires_at = now + Duration::seconds(SESSION_TTL_SECONDS);

    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "createdAt", "created_at",
            "email", "email_verified", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, $2, $3, $4, $5, $6, false, $5, 'user', false)
        "#,
    )
    .bind(&user_id)
    .bind(first_name)
    .bind(last_name)
    .bind(now_utc.to_rfc3339())
    .bind(now)
    .bind(email)
    .execute(&mut *tx)
    .await
    .map_err(map_unique_email)?;

    sqlx::query(
        r#"
        INSERT INTO "account" (
            "id", "account_id", "provider_id", "user_id",
            "password", "created_at", "updated_at"
        )
        VALUES ($1, $2, 'credential', $2, $3, $4, $4)
        "#,
    )
    .bind(&account_id)
    .bind(&user_id)
    .bind(&password_hash)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "created_at", "owner_id")
        VALUES ($1, 'My Organization', $2, $3)
        "#,
    )
    .bind(&org_id)
    .bind(now)
    .bind(&user_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "is_default")
        VALUES ($1, $2, $3, 'owner', $4, true)
        "#,
    )
    .bind(&member_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let settings_id: Option<String> = sqlx::query_scalar(
        r#"
        SELECT "id" FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(id) = settings_id {
        let updated = sqlx::query(
            r#"
            UPDATE "webServerSettings"
            SET "instanceOwnerId" = $1, "updated_at" = $2
            WHERE "id" = $3 AND "instanceOwnerId" IS NULL
            "#,
        )
        .bind(&user_id)
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(AuthError::RegistrationDisabled);
        }
    } else {
        sqlx::query(
            r#"
            INSERT INTO "webServerSettings" ("id", "instanceOwnerId", "created_at", "updated_at")
            VALUES ($1, $2, $3, $3)
            "#,
        )
        .bind(generate_id())
        .bind(&user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO "session" (
            "id", "expires_at", "token", "created_at", "updated_at",
            "ip_address", "user_agent", "user_id", "active_organization_id", "auth_method"
        )
        VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, 'password')
        "#,
    )
    .bind(&session_id)
    .bind(expires_at)
    .bind(&token)
    .bind(now)
    .bind(ip_address)
    .bind(user_agent)
    .bind(&user_id)
    .bind(&org_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(CreatedAuthSession {
        token,
        user: UserDto {
            id: user_id,
            name: first_name.to_owned(),
            last_name: last_name.to_owned(),
            email: email.to_owned(),
            email_verified: false,
            image: None,
            role: "owner".to_owned(),
            two_factor_enabled: false,
            created_at: now_utc,
            updated_at: now_utc,
        },
    })
}

fn map_unique_email(err: sqlx::Error) -> AuthError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return AuthError::EmailAlreadyExists;
        }
    }
    AuthError::Db(err)
}

/// Verifies email + password against `account` (`provider_id = 'credential'`) and creates a session.
pub(crate) async fn sign_in_with_email(
    pool: &PgPool,
    email: &str,
    password: String,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> Result<CreatedAuthSession, AuthError> {
    if is_sso_enforced(pool).await? {
        return Err(AuthError::SsoEnforced);
    }

    let now = Utc::now().naive_utc();
    let row = sqlx::query(
        r#"
        SELECT
            u."id" AS user_id,
            u."firstName" AS user_first_name,
            u."lastName" AS user_last_name,
            u."email" AS user_email,
            u."email_verified" AS user_email_verified,
            u."image" AS user_image,
            COALESCE(u."two_factor_enabled", false) AS user_two_factor_enabled,
            COALESCE(u."created_at", u."updated_at") AS user_created_at,
            u."updated_at" AS user_updated_at,
            u."deactivatedAt" AS user_deactivated_at,
            u."banned" AS user_banned,
            u."ban_expires" AS user_ban_expires,
            a."password" AS account_password
        FROM "user" u
        INNER JOIN "account" a
            ON a."user_id" = u."id" AND a."provider_id" = 'credential'
        WHERE lower(u."email") = $1
        LIMIT 1
        "#,
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        tokio::task::spawn_blocking(move || dummy_verify_password(&password))
            .await
            .ok();
        return Err(AuthError::InvalidCredentials);
    };

    let stored_hash: Option<String> = row.get("account_password");
    let Some(hash) = stored_hash else {
        tokio::task::spawn_blocking(move || dummy_verify_password(&password))
            .await
            .ok();
        return Err(AuthError::InvalidCredentials);
    };

    let password_ok = tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .map_err(|_| AuthError::PasswordHash)?;
    if !password_ok {
        return Err(AuthError::InvalidCredentials);
    }

    let deactivated_at: Option<NaiveDateTime> = row.get("user_deactivated_at");
    let banned: Option<bool> = row.get("user_banned");
    let ban_expires: Option<NaiveDateTime> = row.get("user_ban_expires");
    let is_banned = banned.unwrap_or(false) && ban_expires.is_none_or(|exp| exp > now);
    if deactivated_at.is_some() || is_banned {
        return Err(AuthError::AccountDisabled);
    }

    let user_id: String = row.get("user_id");
    let default_member: Option<(String, String)> = sqlx::query_as(
        r#"
        SELECT "organization_id", "role"
        FROM "member"
        WHERE "user_id" = $1
        ORDER BY "is_default" DESC, "created_at" DESC
        LIMIT 1
        "#,
    )
    .bind(&user_id)
    .fetch_optional(pool)
    .await?;

    let (active_org_id, effective_role) = match default_member {
        Some((org_id, role)) => (Some(org_id), role),
        None => (None, "member".to_owned()),
    };

    let session_id = generate_id();
    let token = generate_token();
    let expires_at = now + Duration::seconds(SESSION_TTL_SECONDS);

    sqlx::query(
        r#"
        INSERT INTO "session" (
            "id", "expires_at", "token", "created_at", "updated_at",
            "ip_address", "user_agent", "user_id", "active_organization_id", "auth_method"
        )
        VALUES ($1, $2, $3, $4, $4, $5, $6, $7, $8, 'password')
        "#,
    )
    .bind(&session_id)
    .bind(expires_at)
    .bind(&token)
    .bind(now)
    .bind(ip_address)
    .bind(user_agent)
    .bind(&user_id)
    .bind(active_org_id)
    .execute(pool)
    .await?;

    Ok(CreatedAuthSession {
        token,
        user: UserDto {
            id: user_id,
            name: row.get("user_first_name"),
            last_name: row.get("user_last_name"),
            email: row.get("user_email"),
            email_verified: row.get("user_email_verified"),
            image: row.get("user_image"),
            role: effective_role,
            two_factor_enabled: row.get("user_two_factor_enabled"),
            created_at: to_utc(row.get::<NaiveDateTime, _>("user_created_at")),
            updated_at: to_utc(row.get::<NaiveDateTime, _>("user_updated_at")),
        },
    })
}

pub(crate) async fn delete_session_by_token(pool: &PgPool, token: &str) -> Result<(), AuthError> {
    sqlx::query(r#"DELETE FROM "session" WHERE "token" = $1"#)
        .bind(token)
        .execute(pool)
        .await?;
    Ok(())
}

pub(crate) async fn list_user_organizations(
    pool: &PgPool,
    user_id: &str,
) -> Result<Vec<OrganizationDto>, AuthError> {
    let rows = sqlx::query(
        r#"
        SELECT
            o."id",
            o."name",
            o."slug",
            o."logo",
            o."created_at",
            o."metadata"
        FROM "organization" o
        INNER JOIN "member" m ON m."organization_id" = o."id"
        WHERE m."user_id" = $1
        ORDER BY m."is_default" DESC, o."created_at" ASC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| OrganizationDto {
            id: row.get("id"),
            name: row.get("name"),
            slug: row.get("slug"),
            logo: row.get("logo"),
            created_at: to_utc(row.get::<NaiveDateTime, _>("created_at")),
            metadata: row.get("metadata"),
        })
        .collect())
}

pub(crate) async fn set_active_organization(
    pool: &PgPool,
    session_id: &str,
    user_id: &str,
    organization_id: Option<&str>,
) -> Result<Option<OrganizationDto>, AuthError> {
    let now = Utc::now().naive_utc();
    let Some(org_id) = organization_id else {
        sqlx::query(
            r#"UPDATE "session" SET "active_organization_id" = NULL, "updated_at" = $1 WHERE "id" = $2"#,
        )
        .bind(now)
        .bind(session_id)
        .execute(pool)
        .await?;
        return Ok(None);
    };

    let row = sqlx::query(
        r#"
        SELECT
            o."id",
            o."name",
            o."slug",
            o."logo",
            o."created_at",
            o."metadata"
        FROM "organization" o
        INNER JOIN "member" m ON m."organization_id" = o."id"
        WHERE m."user_id" = $1 AND o."id" = $2
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(AuthError::Forbidden);
    };

    sqlx::query(
        r#"UPDATE "session" SET "active_organization_id" = $1, "updated_at" = $2 WHERE "id" = $3"#,
    )
    .bind(org_id)
    .bind(now)
    .bind(session_id)
    .execute(pool)
    .await?;

    Ok(Some(OrganizationDto {
        id: row.get("id"),
        name: row.get("name"),
        slug: row.get("slug"),
        logo: row.get("logo"),
        created_at: to_utc(row.get::<NaiveDateTime, _>("created_at")),
        metadata: row.get("metadata"),
    }))
}
