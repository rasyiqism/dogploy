//! Shared runtime services, auth/RBAC helpers, and tRPC serialization helpers.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use dogploy_auth::{
    load_member_permissions, require_org_session, AuthError, AuthSession, AuthState,
    MemberPermissions,
};
use dogploy_crypto::FieldCipher;
use dogploy_db::PgPool;
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, DockerClient, SshPool};
use dogploy_trpc::{SuperValue, TrpcContext, TrpcError, TrpcErrorCode};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Number, Value};
use sqlx::Row;

pub const SENSITIVE_VERIFICATION_REQUIRED: &str = "SENSITIVE_VERIFICATION_REQUIRED";
pub const SENSITIVE_WINDOW_SECS: i64 = 5 * 60;
const SENSITIVE_WINDOW_STD: StdDuration = StdDuration::from_secs(5 * 60);
const MAX_VERIFICATION_ATTEMPTS: u32 = 5;

/// Shared dependencies injected into all ported tRPC router handlers.
pub struct AppServices {
    pub pool: PgPool,
    pub cipher: FieldCipher,
    pub ssh: SshPool,
    pub docker: Option<DockerClient>,
    pub queue: DeploymentQueue,
    pub auth: Arc<AuthState>,
    pub paths: BasePaths,
    pub trust_proxy: bool,
    verification_attempts: Mutex<HashMap<String, (u32, Instant)>>,
}

impl fmt::Debug for AppServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppServices")
            .field("pool", &"[PgPool]")
            .field("cipher", &self.cipher)
            .field("ssh", &"[SshPool]")
            .field("docker_available", &self.docker.is_some())
            .field("queue", &"[DeploymentQueue]")
            .field("auth", &self.auth)
            .field("paths", &self.paths)
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

impl AppServices {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: PgPool,
        cipher: FieldCipher,
        ssh: SshPool,
        docker: Option<DockerClient>,
        queue: DeploymentQueue,
        auth: Arc<AuthState>,
        paths: BasePaths,
        trust_proxy: bool,
    ) -> Self {
        Self {
            pool,
            cipher,
            ssh,
            docker,
            queue,
            auth,
            paths,
            trust_proxy,
            verification_attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Consumes one password re-verification attempt before verifying the bcrypt hash.
    ///
    /// Matches upstream `consumeVerificationAttempt` (5 attempts per 5-minute window).
    pub fn consume_verification_attempt(&self, user_id: &str) -> bool {
        let now = Instant::now();
        let mut attempts = self
            .verification_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match attempts.get_mut(user_id) {
            Some((count, first_at)) if now.duration_since(*first_at) <= SENSITIVE_WINDOW_STD => {
                *count = count.saturating_add(1);
                *count <= MAX_VERIFICATION_ATTEMPTS
            }
            _ => {
                attempts.insert(user_id.to_owned(), (1, now));
                true
            }
        }
    }

    pub fn reset_verification_attempts(&self, user_id: &str) {
        let mut attempts = self
            .verification_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        attempts.remove(user_id);
    }
}

pub fn generate_id() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn generate_random_secret(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn is_api_key_request(ctx: &TrpcContext) -> bool {
    ctx.request_headers.get("x-api-key").is_some()
}

pub fn map_auth_err(err: AuthError) -> TrpcError {
    match err {
        AuthError::Unauthorized => TrpcError::new(TrpcErrorCode::Unauthorized, "Unauthorized"),
        AuthError::Forbidden => TrpcError::new(TrpcErrorCode::Forbidden, "Forbidden"),
        AuthError::Db(db_err) => map_db_err(db_err),
        other => TrpcError::new(TrpcErrorCode::BadRequest, other.to_string()),
    }
}

pub fn map_db_err(err: sqlx::Error) -> TrpcError {
    tracing::error!(error = %err, "database error in tRPC handler");
    TrpcError::new(TrpcErrorCode::InternalServerError, "Database error")
}

pub fn require_session(ctx: &TrpcContext) -> Result<AuthSession, TrpcError> {
    let Some(val) = ctx.session.as_ref() else {
        return Err(TrpcError::new(TrpcErrorCode::Unauthorized, "Unauthorized"));
    };

    let get_str = |key: &str| {
        val.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::Unauthorized, "Invalid session context"))
    };

    let expires_raw = get_str("expiresAt")?;
    let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| TrpcError::new(TrpcErrorCode::Unauthorized, "Invalid session context"))?;

    let active_organization_id = val
        .get("activeOrganizationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Ok(AuthSession {
        session_id: get_str("sessionId")?,
        user_id: get_str("userId")?,
        email: get_str("email")?,
        name: get_str("name")?,
        role: get_str("role")?,
        active_organization_id,
        two_factor_enabled: val
            .get("twoFactorEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        expires_at,
    })
}

/// Requires an authenticated session with an active organization and loads
/// fresh RBAC permissions from `"member"` (never trusting stale session roles).
pub async fn require_org_ctx(
    services: &AppServices,
    ctx: &TrpcContext,
) -> Result<(AuthSession, String, MemberPermissions), TrpcError> {
    let session = require_session(ctx)?;
    let (_, org_id_ref) = require_org_session(Some(&session)).map_err(map_auth_err)?;
    let org_id = org_id_ref.to_owned();

    let perms = load_member_permissions(&services.pool, &session.user_id, &org_id)
        .await
        .map_err(map_auth_err)?
        .ok_or_else(|| {
            TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not a member of this organization",
            )
        })?;

    Ok((session, org_id, perms))
}

pub async fn is_sso_enforced(pool: &PgPool) -> Result<bool, TrpcError> {
    let enforced: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT "enforceSSO" FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;
    Ok(enforced.unwrap_or(false))
}

pub async fn resolve_instance_owner_id(pool: &PgPool) -> Result<Option<String>, TrpcError> {
    let configured: Option<Option<String>> = sqlx::query_scalar(
        r#"
        SELECT "instanceOwnerId" FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;

    if let Some(Some(owner_id)) = configured {
        return Ok(Some(owner_id));
    }

    let first_owner: Option<String> = sqlx::query_scalar(
        r#"
        SELECT m."user_id"
        FROM "member" m
        INNER JOIN "user" u ON u."id" = m."user_id"
        WHERE m."role" = 'owner'
        ORDER BY u."createdAt" ASC
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;

    Ok(first_owner)
}

pub async fn is_sensitive_action_allowed(
    services: &AppServices,
    session_id: &str,
    is_api_key: bool,
) -> Result<bool, TrpcError> {
    if is_api_key {
        return Ok(true);
    }

    let row = sqlx::query(
        r#"
        SELECT
            s."active_organization_id" AS active_org_id,
            s."created_at" AS created_at,
            s."sensitive_verified_at" AS sensitive_verified_at,
            s."impersonated_by" AS impersonated_by
        FROM "session" s
        WHERE s."id" = $1
        LIMIT 1
        "#,
    )
    .bind(session_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Ok(false);
    };

    let active_org_id: Option<String> = row.get("active_org_id");
    let Some(org_id) = active_org_id.filter(|id| !id.is_empty()) else {
        return Ok(true);
    };

    let required: Option<bool> = sqlx::query_scalar(
        r#"SELECT "require_sensitive_action_verification" FROM "organization" WHERE "id" = $1 LIMIT 1"#,
    )
    .bind(&org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    if !required.unwrap_or(false) {
        return Ok(true);
    }

    let impersonated_by: Option<String> = row.get("impersonated_by");
    if impersonated_by.is_some() {
        return Ok(false);
    }

    let created_at: NaiveDateTime = row.get("created_at");
    let verified_at: Option<NaiveDateTime> = row.get("sensitive_verified_at");
    let last_verified = verified_at
        .map(|v| if v > created_at { v } else { created_at })
        .unwrap_or(created_at);

    let elapsed = Utc::now().naive_utc().signed_duration_since(last_verified);
    Ok(elapsed.num_milliseconds() <= SENSITIVE_WINDOW_SECS * 1000)
}

pub async fn require_sensitive_verification(
    services: &AppServices,
    session_id: &str,
    is_api_key: bool,
) -> Result<(), TrpcError> {
    if !is_sensitive_action_allowed(services, session_id, is_api_key).await? {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            SENSITIVE_VERIFICATION_REQUIRED,
        ));
    }
    Ok(())
}

/// Resolves the exact OSS Dokploy permission matrix for a membership record.
///
/// Custom/enterprise roles are intentionally excluded; unrecognized roles fail closed.
pub fn resolve_oss_permissions(perms: &MemberPermissions) -> Value {
    let is_owner = perms.role == "owner";
    let is_admin = perms.role == "admin";
    let is_member = perms.role == "member";
    let priv_role = is_owner || is_admin;

    json!({
        "organization": {
            "update": priv_role,
            "delete": is_owner,
        },
        "member": {
            "read": priv_role,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "invitation": {
            "create": priv_role,
            "cancel": priv_role,
        },
        "team": {
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "ac": {
            "create": priv_role,
            "read": priv_role || is_member,
            "update": priv_role,
            "delete": priv_role,
        },
        "project": {
            "create": priv_role || (is_member && perms.can_create_projects),
            "delete": priv_role || (is_member && perms.can_delete_projects),
        },
        "service": {
            "create": priv_role || (is_member && perms.can_create_services),
            "read": priv_role || is_member,
            "delete": priv_role || (is_member && perms.can_delete_services),
        },
        "environment": {
            "create": priv_role || (is_member && perms.can_create_environments),
            "read": priv_role || is_member,
            "delete": priv_role || (is_member && perms.can_delete_environments),
        },
        "docker": {
            "read": priv_role || (is_member && perms.can_access_to_docker),
        },
        "sshKeys": {
            "read": priv_role || (is_member && perms.can_access_to_ssh_keys),
            "create": priv_role || (is_member && perms.can_access_to_ssh_keys),
            "delete": priv_role || (is_member && perms.can_access_to_ssh_keys),
        },
        "gitProviders": {
            "read": priv_role || (is_member && perms.can_access_to_git_providers),
            "create": priv_role || (is_member && perms.can_access_to_git_providers),
            "delete": priv_role || (is_member && perms.can_access_to_git_providers),
        },
        "traefikFiles": {
            "read": priv_role || (is_member && perms.can_access_to_traefik_files),
            "write": priv_role,
        },
        "api": {
            "read": priv_role || (is_member && perms.can_access_to_api),
        },
        "telemetryProvider": {
            "read": priv_role,
            "create": priv_role,
            "delete": priv_role,
        },
        "sandbox": {
            "read": priv_role,
            "create": priv_role,
            "delete": priv_role,
        },
        "volume": {
            "read": priv_role || is_member,
            "create": priv_role || is_member,
            "delete": priv_role || is_member,
        },
        "deployment": {
            "read": priv_role || is_member,
            "create": priv_role || is_member,
            "cancel": priv_role || is_member,
        },
        "envVars": {
            "read": priv_role || is_member,
            "write": priv_role || is_member,
        },
        "projectEnvVars": {
            "read": priv_role || is_member,
            "write": priv_role || is_member,
        },
        "environmentEnvVars": {
            "read": priv_role || is_member,
            "write": priv_role || is_member,
        },
        "server": {
            "read": priv_role,
            "create": priv_role,
            "delete": priv_role,
            "terminal": priv_role,
        },
        "registry": {
            "read": priv_role,
            "create": priv_role,
            "delete": priv_role,
        },
        "certificate": {
            "read": priv_role,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "backup": {
            "read": priv_role || is_member,
            "create": priv_role || is_member,
            "update": priv_role || is_member,
            "delete": priv_role || is_member,
            "restore": priv_role || is_member,
        },
        "volumeBackup": {
            "read": priv_role || is_member,
            "create": priv_role || is_member,
            "update": priv_role || is_member,
            "delete": priv_role || is_member,
            "restore": priv_role || is_member,
        },
        "schedule": {
            "read": priv_role || is_member,
            "create": priv_role || is_member,
            "update": priv_role || is_member,
            "delete": priv_role || is_member,
        },
        "domain": {
            "read": priv_role || is_member,
            "create": priv_role || is_member,
            "delete": priv_role || is_member,
        },
        "destination": {
            "read": priv_role,
            "create": priv_role,
            "delete": priv_role,
        },
        "notification": {
            "read": priv_role,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "tag": {
            "read": priv_role || is_member,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "logs": {
            "read": priv_role || is_member,
        },
        "monitoring": {
            "read": priv_role || is_member,
        },
        "auditLog": {
            "read": priv_role,
        },
        "vaultProvider": {
            "read": priv_role || is_member,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "dnsProvider": {
            "read": priv_role,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "telemetryProvider": {
            "read": priv_role,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "ai": {
            "read": priv_role,
            "create": priv_role,
            "update": priv_role,
            "delete": priv_role,
        },
        "resourceLimits": {
            "override": priv_role,
        },
    })
}

pub fn has_permission(perms: &MemberPermissions, resource: &str, action: &str) -> bool {
    resolve_oss_permissions(perms)
        .get(resource)
        .and_then(|r| r.get(action))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn require_permission(
    perms: &MemberPermissions,
    resource: &str,
    action: &str,
) -> Result<(), TrpcError> {
    if !has_permission(perms, resource, action) {
        return Err(TrpcError::new(TrpcErrorCode::Forbidden, "Permission denied"));
    }
    Ok(())
}

pub fn parse_input<T: DeserializeOwned>(input: Value) -> Result<T, TrpcError> {
    serde_json::from_value(input)
        .map_err(|err| TrpcError::bad_request(format!("Invalid input: {err}")))
}

pub fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

pub fn is_valid_email(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 {
        return false;
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    !tld.is_empty() && !domain.starts_with('.') && !domain.ends_with('.')
}

/// Mirrors upstream `STRONG_PASSWORD_REGEX`:
/// min 8 chars, at least one lowercase, uppercase, digit, and non-alphanumeric char.
pub fn is_strong_password(password: &str) -> bool {
    password.chars().count() >= 8
        && password.chars().any(|c| c.is_ascii_lowercase())
        && password.chars().any(|c| c.is_ascii_uppercase())
        && password.chars().any(|c| c.is_ascii_digit())
        && password.chars().any(|c| !c.is_ascii_alphanumeric())
}

pub fn naive_to_iso(ts: NaiveDateTime) -> String {
    DateTime::<Utc>::from_naive_utc_and_offset(ts, Utc)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn super_date(ts: NaiveDateTime) -> SuperValue {
    SuperValue::Date(naive_to_iso(ts))
}

pub fn super_opt_date(ts: Option<NaiveDateTime>) -> SuperValue {
    match ts {
        Some(v) => super_date(v),
        None => SuperValue::Null,
    }
}

pub fn super_opt_str(val: Option<String>) -> SuperValue {
    match val {
        Some(s) => SuperValue::String(s),
        None => SuperValue::Null,
    }
}

pub fn json_to_super(value: &Value) -> SuperValue {
    match value {
        Value::Null => SuperValue::Null,
        Value::Bool(b) => SuperValue::Bool(*b),
        Value::Number(n) => SuperValue::Number(n.clone()),
        Value::String(s) => SuperValue::String(s.clone()),
        Value::Array(items) => SuperValue::Array(items.iter().map(json_to_super).collect()),
        Value::Object(map) => SuperValue::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), json_to_super(v)))
                .collect(),
        ),
    }
}

pub fn super_i64(v: i64) -> SuperValue {
    SuperValue::Number(Number::from(v))
}

pub fn super_obj(entries: Vec<(&str, SuperValue)>) -> SuperValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_owned(), v);
    }
    SuperValue::Object(map)
}
