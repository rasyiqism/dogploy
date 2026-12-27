//! Port of upstream `gitea` tRPC router (8 procedures).
//!
//! Security invariants:
//! - `client_secret`, `access_token`, and `refresh_token` are encrypted with
//!   `FieldCipher` (`enc:v1:`) on write and NEVER returned (neither plaintext
//!   nor ciphertext) in any API response.
//! - Organization scoping and `accessedGitProviders` RBAC are enforced on every
//!   query and mutation (including `getGiteaUrl`); cross-org lookups return
//!   `NOT_FOUND`.
//! - `update` enforces `can_manage_provider_secrets` (provider owner or org
//!   admin/owner only) and `require_sensitive_verification`.
//! - Self-hosted `giteaUrl` and `giteaInternalUrl` allow `http://` and
//!   `https://` but are validated via `git_http::validate_outbound_url`
//!   (blocking metadata endpoints, NAT64-embedded metadata, and non-canonical
//!   numeric IPv4; allowing RFC1918/LAN, loopback, and Tailscale).
//! - Outbound Gitea API calls use `git_http::build_http_client` (redirects
//!   disabled), enforce same-origin checks on pagination, validate path
//!   segments before interpolation, refresh expired OAuth tokens on every API
//!   call (`getGiteaRepositories`, `getGiteaBranches`, `testConnection`), and
//!   never hold a DB transaction across network I/O.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, decrypt_secret_opt, validate_outbound_url};
use crate::api::git_provider::{
    assert_git_provider_access, can_manage_provider_secrets, get_accessible_git_provider_ids,
    parse_excluded_repositories,
};

const GITEA_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PAGINATION_PAGES: usize = 50;
const PER_PAGE: usize = 50;
const TOKEN_REFRESH_MARGIN_SECS: i64 = 300;
const DEFAULT_GITEA_SCOPES: &str = "repo,repo:status,read:user,read:org";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGiteaInput {
    name: String,
    gitea_url: String,
    #[serde(default)]
    gitea_internal_url: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    git_provider_id: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at: Option<i32>,
    #[serde(default)]
    scopes: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GiteaIdInput {
    gitea_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GiteaBranchesInput {
    owner: String,
    repository_name: String,
    #[serde(default)]
    gitea_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GiteaTestConnectionInput {
    #[serde(default)]
    gitea_id: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    organization_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGiteaInput {
    gitea_id: String,
    name: String,
    gitea_url: String,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitea_internal_url: Option<Option<String>>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    client_secret: Option<Option<String>>,
    #[allow(dead_code)]
    #[serde(default)]
    git_provider_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    access_token: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    refresh_token: Option<Option<String>>,
    #[serde(default)]
    expires_at: Option<i32>,
    #[serde(default)]
    scopes: Option<String>,
}

struct GiteaCredentials {
    gitea_id: String,
    gitea_url: String,
    gitea_internal_url: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_at: Option<i32>,
}

impl GiteaCredentials {
    fn base_url(&self) -> &str {
        let candidate = self
            .gitea_internal_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.gitea_url);
        candidate.trim_end_matches('/')
    }
}

/// Normalizes a Gitea base URL (`http://` or `https://`), rejecting userinfo,
/// invalid schemes, empty hosts, and trailing slashes.
pub fn normalize_gitea_url(raw: &str) -> Result<String, TrpcError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("giteaUrl is required"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| TrpcError::bad_request("Invalid Gitea URL"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(TrpcError::bad_request(
                "Gitea URL must use http or https",
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TrpcError::bad_request(
            "Gitea URL must not contain credentials",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(TrpcError::bad_request("Invalid Gitea URL"));
    }
    Ok(trimmed.to_owned())
}

fn validate_path_segment(segment: &str, label: &str) -> Result<String, TrpcError> {
    let s = segment.trim();
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains('?')
        || s.contains('#')
        || s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TrpcError::bad_request(format!("Invalid Gitea {label}")));
    }
    Ok(s.to_owned())
}

fn encrypt_optional_secret(
    services: &AppServices,
    raw: Option<String>,
) -> Result<Option<String>, TrpcError> {
    match raw.filter(|s| !s.is_empty()) {
        Some(value) => services
            .cipher
            .encrypt(&value)
            .map(Some)
            .map_err(|_| {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to encrypt secret",
                )
            }),
        None => Ok(None),
    }
}

fn encrypt_double_option_secret(
    services: &AppServices,
    value: Option<Option<String>>,
) -> Result<Option<Option<String>>, TrpcError> {
    match value {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(raw)) if raw.is_empty() => Ok(Some(None)),
        Some(Some(raw)) => {
            let encrypted = services.cipher.encrypt(&raw).map_err(|_| {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to encrypt secret",
                )
            })?;
            Ok(Some(Some(encrypted)))
        }
    }
}

async fn load_gitea_credentials(
    services: &AppServices,
    gitea_id: &str,
) -> Result<GiteaCredentials, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "giteaId",
            "giteaUrl",
            "giteaInternalUrl",
            "client_id",
            "client_secret",
            "access_token",
            "refresh_token",
            "expires_at"
        FROM "gitea"
        WHERE "giteaId" = $1
        LIMIT 1
        "#,
    )
    .bind(gitea_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found"))?;

    let client_secret_raw: Option<String> = row.get("client_secret");
    let access_raw: Option<String> = row.get("access_token");
    let refresh_raw: Option<String> = row.get("refresh_token");

    Ok(GiteaCredentials {
        gitea_id: row.get("giteaId"),
        gitea_url: row.get("giteaUrl"),
        gitea_internal_url: row.get("giteaInternalUrl"),
        client_id: row.get("client_id"),
        client_secret: decrypt_secret_opt(&services.cipher, client_secret_raw.as_deref())?,
        access_token: decrypt_secret_opt(&services.cipher, access_raw.as_deref())?,
        refresh_token: decrypt_secret_opt(&services.cipher, refresh_raw.as_deref())?,
        expires_at: row.get("expires_at"),
    })
}

async fn refresh_gitea_token_if_expired(
    services: &AppServices,
    creds: &mut GiteaCredentials,
) -> Result<(), TrpcError> {
    let Some(client_id) = creds.client_id.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(client_secret) = creds.client_secret.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(refresh_token) = creds.refresh_token.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };

    let now = Utc::now().timestamp();
    if let Some(expires_at) = creds.expires_at {
        if i64::from(expires_at) > now + TOKEN_REFRESH_MARGIN_SECS && creds.access_token.is_some() {
            return Ok(());
        }
    } else if creds.access_token.is_some() {
        return Ok(());
    }

    let base_url = normalize_gitea_url(creds.base_url())?;
    let token_url = format!("{base_url}/login/oauth/access_token");
    let validated = validate_outbound_url(&token_url, true).await?;

    let client = build_http_client(GITEA_HTTP_TIMEOUT)?;
    let resp = client
        .post(validated)
        .header(ACCEPT, "application/json")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
        .send()
        .await
        .map_err(|_| TrpcError::bad_request("Failed to refresh Gitea token"))?;

    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Failed to refresh Gitea token (HTTP {})",
            resp.status().as_u16()
        )));
    }

    let data: Value = resp
        .json()
        .await
        .map_err(|_| TrpcError::bad_request("Invalid Gitea token refresh response"))?;

    let new_access = data
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| TrpcError::bad_request("Gitea refresh response missing access_token"))?;
    let new_refresh = data
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let expires_in = data.get("expires_in").and_then(Value::as_i64).unwrap_or(3600);
    let new_expires = i32::try_from(Utc::now().timestamp() + expires_in).ok();

    let enc_access = services.cipher.encrypt(&new_access).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt access token",
        )
    })?;
    let enc_refresh = match new_refresh.as_deref() {
        Some(rt) => Some(services.cipher.encrypt(rt).map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to encrypt refresh token",
            )
        })?),
        None => None,
    };

    sqlx::query(
        r#"
        UPDATE "gitea"
        SET
            "access_token" = $1,
            "refresh_token" = COALESCE($2, "refresh_token"),
            "expires_at" = $3
        WHERE "giteaId" = $4
        "#,
    )
    .bind(&enc_access)
    .bind(&enc_refresh)
    .bind(new_expires)
    .bind(&creds.gitea_id)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    creds.access_token = Some(new_access);
    if let Some(rt) = new_refresh {
        creds.refresh_token = Some(rt);
    }
    creds.expires_at = new_expires;
    Ok(())
}

async fn gitea_get_paginated(
    creds: &GiteaCredentials,
    path_prefix: &str,
) -> Result<Vec<Value>, TrpcError> {
    let access_token = creds
        .access_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TrpcError::new(
                TrpcErrorCode::Unauthorized,
                "No access token available. Please authorize with Gitea.",
            )
        })?;

    let base_url = normalize_gitea_url(creds.base_url())?;
    let base_validated = validate_outbound_url(&base_url, true).await?;
    let base_origin = base_validated.origin();

    let client = build_http_client(GITEA_HTTP_TIMEOUT)?;
    let mut results = Vec::new();
    let mut page = 1usize;

    loop {
        if page > MAX_PAGINATION_PAGES {
            break;
        }

        let sep = if path_prefix.contains('?') { '&' } else { '?' };
        let raw_url = format!("{base_url}{path_prefix}{sep}page={page}&limit={PER_PAGE}");
        let validated = validate_outbound_url(&raw_url, true).await?;
        if validated.origin() != base_origin {
            return Err(TrpcError::bad_request(
                "Gitea pagination URL changed origin",
            ));
        }

        let resp = client
            .get(validated)
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, format!("token {access_token}"))
            .send()
            .await
            .map_err(|_| TrpcError::bad_request("Failed to reach Gitea API"))?;

        if !resp.status().is_success() {
            return Err(TrpcError::bad_request(format!(
                "Failed to fetch from Gitea (HTTP {})",
                resp.status().as_u16()
            )));
        }

        let items: Vec<Value> = resp
            .json()
            .await
            .map_err(|_| TrpcError::bad_request("Invalid Gitea API response"))?;

        let count = items.len();
        if count == 0 {
            break;
        }

        results.extend(items);
        if count < PER_PAGE {
            break;
        }
        page += 1;
    }

    Ok(results)
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // gitea.create (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitea.create", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "gitProviders", "create")?;
                require_sensitive_verification(
                    &services,
                    &session.session_id,
                    is_api_key_request(&ctx),
                )
                .await?;

                let parsed: CreateGiteaInput = parse_input(input)?;
                if parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("name is required"));
                }

                let gitea_url = normalize_gitea_url(&parsed.gitea_url)?;
                validate_outbound_url(&gitea_url, true).await?;

                let gitea_internal_url = match parsed
                    .gitea_internal_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => {
                        let normalized = normalize_gitea_url(raw)?;
                        validate_outbound_url(&normalized, true).await?;
                        Some(normalized)
                    }
                    None => None,
                };

                let enc_client_secret = encrypt_optional_secret(&services, parsed.client_secret)?;
                let enc_access_token = encrypt_optional_secret(&services, parsed.access_token)?;
                let enc_refresh_token = encrypt_optional_secret(&services, parsed.refresh_token)?;

                let gp_id = generate_id();
                let gitea_id = generate_id();
                let created_at = Utc::now().to_rfc3339();
                let client_id = parsed
                    .client_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let redirect_uri = parsed
                    .redirect_uri
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let scopes = parsed
                    .scopes
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_GITEA_SCOPES)
                    .to_owned();

                let mut tx = services.pool.begin().await.map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "git_provider" (
                        "gitProviderId", "name", "providerType", "createdAt",
                        "organizationId", "userId", "sharedWithOrganization", "excludedRepositories"
                    )
                    VALUES ($1, $2, 'gitea', $3, $4, $5, false, '[]'::jsonb)
                    "#,
                )
                .bind(&gp_id)
                .bind(parsed.name.trim())
                .bind(&created_at)
                .bind(&org_id)
                .bind(&session.user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "gitea" (
                        "giteaId", "giteaUrl", "giteaInternalUrl", "redirect_uri",
                        "client_id", "client_secret", "gitProviderId",
                        "access_token", "refresh_token", "expires_at", "scopes"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                    "#,
                )
                .bind(&gitea_id)
                .bind(&gitea_url)
                .bind(&gitea_internal_url)
                .bind(&redirect_uri)
                .bind(&client_id)
                .bind(&enc_client_secret)
                .bind(&gp_id)
                .bind(&enc_access_token)
                .bind(&enc_refresh_token)
                .bind(parsed.expires_at)
                .bind(&scopes)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "giteaId": gitea_id,
                    "clientId": client_id,
                    "giteaUrl": gitea_url,
                }))
            }
        });
    }

    // gitea.one (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitea.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GiteaIdInput = parse_input(input)?;
                if parsed.gitea_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("giteaId is required"));
                }

                // Never select or return secret columns (`client_secret`, `access_token`, `refresh_token`).
                let row = sqlx::query(
                    r#"
                    SELECT
                        gt."giteaId",
                        gt."giteaUrl",
                        gt."giteaInternalUrl",
                        gt."redirect_uri",
                        gt."client_id",
                        gt."expires_at",
                        gt."scopes",
                        gt."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gt."giteaId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitea_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found")
                })?;

                let gp_id: String = row.get("gitProviderId");
                let gp_org_id: String = row.get("gpOrganizationId");

                assert_git_provider_access(
                    &services.pool,
                    &session.user_id,
                    &org_id,
                    &perms,
                    &gp_id,
                    &gp_org_id,
                )
                .await?;

                Ok(json!({
                    "giteaId": row.get::<String, _>("giteaId"),
                    "giteaUrl": row.get::<String, _>("giteaUrl"),
                    "giteaInternalUrl": row.get::<Option<String>, _>("giteaInternalUrl"),
                    "redirectUri": row.get::<Option<String>, _>("redirect_uri"),
                    "clientId": row.get::<Option<String>, _>("client_id"),
                    "clientSecret": Value::Null,
                    "accessToken": Value::Null,
                    "refreshToken": Value::Null,
                    "expiresAt": row.get::<Option<i32>, _>("expires_at"),
                    "scopes": row.get::<Option<String>, _>("scopes"),
                    "gitProviderId": gp_id,
                    "gitProvider": {
                        "gitProviderId": row.get::<String, _>("gitProviderId"),
                        "name": row.get::<String, _>("gpName"),
                        "providerType": row.get::<String, _>("gpProviderType"),
                        "createdAt": row.get::<String, _>("gpCreatedAt"),
                        "organizationId": gp_org_id,
                        "userId": row.get::<String, _>("gpUserId"),
                        "sharedWithOrganization": row.get::<bool, _>("gpSharedWithOrganization"),
                    }
                }))
            }
        });
    }

    // gitea.giteaProviders (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitea.giteaProviders", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let accessible = get_accessible_git_provider_ids(
                    &services.pool,
                    &session.user_id,
                    &org_id,
                    &perms,
                )
                .await?;

                if accessible.is_empty() {
                    return Ok(json!([]));
                }

                let ids: Vec<String> = accessible.into_iter().collect();

                let rows = sqlx::query(
                    r#"
                    SELECT
                        gt."giteaId",
                        gp."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gp."organizationId" = $1
                      AND gp."gitProviderId" = ANY($2)
                      AND gt."client_id" IS NOT NULL
                      AND gt."client_id" <> ''
                      AND gt."client_secret" IS NOT NULL
                      AND gt."client_secret" <> ''
                    ORDER BY gp."createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .bind(&ids)
                .fetch_all(&services.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "giteaId": r.get::<String, _>("giteaId"),
                            "gitProvider": {
                                "gitProviderId": r.get::<String, _>("gitProviderId"),
                                "name": r.get::<String, _>("gpName"),
                                "providerType": r.get::<String, _>("gpProviderType"),
                                "createdAt": r.get::<String, _>("gpCreatedAt"),
                                "organizationId": r.get::<String, _>("gpOrganizationId"),
                                "userId": r.get::<String, _>("gpUserId"),
                                "sharedWithOrganization": r.get::<bool, _>("gpSharedWithOrganization"),
                            }
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // gitea.getGiteaRepositories (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitea.getGiteaRepositories", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GiteaIdInput = parse_input(input)?;
                if parsed.gitea_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("Gitea provider ID is required."));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."excludedRepositories"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gt."giteaId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitea_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found")
                })?;

                let gp_id: String = row.get("gitProviderId");
                let gp_org_id: String = row.get("organizationId");
                let excluded_raw: Value = row.get("excludedRepositories");

                assert_git_provider_access(
                    &services.pool,
                    &session.user_id,
                    &org_id,
                    &perms,
                    &gp_id,
                    &gp_org_id,
                )
                .await?;

                let mut creds = load_gitea_credentials(&services, &parsed.gitea_id).await?;
                refresh_gitea_token_if_expired(&services, &mut creds).await?;

                let repos = gitea_get_paginated(&creds, "/api/v1/user/repos").await?;

                let excluded_ids: HashSet<String> = parse_excluded_repositories(&excluded_raw)
                    .into_iter()
                    .map(|r| r.id)
                    .collect();

                let mapped: Vec<Value> = repos
                    .into_iter()
                    .filter(|repo| {
                        let id_str = repo.get("id").map(|v| match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        });
                        !id_str.is_some_and(|id| excluded_ids.contains(&id))
                    })
                    .map(|repo| {
                        json!({
                            "id": repo.get("id").cloned().unwrap_or(Value::Null),
                            "name": repo.get("name").cloned().unwrap_or(Value::Null),
                            "url": repo.get("full_name").cloned().unwrap_or(Value::Null),
                            "owner": {
                                "username": repo
                                    .pointer("/owner/login")
                                    .cloned()
                                    .unwrap_or(Value::Null),
                            }
                        })
                    })
                    .collect();

                Ok(Value::Array(mapped))
            }
        });
    }

    // gitea.getGiteaBranches (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitea.getGiteaBranches", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GiteaBranchesInput = parse_input(input)?;
                let gitea_id = parsed
                    .gitea_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        TrpcError::bad_request(
                            "Gitea provider ID, owner, and repository name are required.",
                        )
                    })?
                    .to_owned();
                let owner = validate_path_segment(&parsed.owner, "owner")?;
                let repo = validate_path_segment(&parsed.repository_name, "repositoryName")?;

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gt."giteaId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&gitea_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found")
                })?;

                let gp_id: String = row.get("gitProviderId");
                let gp_org_id: String = row.get("organizationId");

                assert_git_provider_access(
                    &services.pool,
                    &session.user_id,
                    &org_id,
                    &perms,
                    &gp_id,
                    &gp_org_id,
                )
                .await?;

                let mut creds = load_gitea_credentials(&services, &gitea_id).await?;
                refresh_gitea_token_if_expired(&services, &mut creds).await?;

                let path = format!(
                    "/api/v1/repos/{}/{}/branches",
                    urlencoding::encode(&owner),
                    urlencoding::encode(&repo),
                );
                let branches = gitea_get_paginated(&creds, &path).await?;

                let mapped: Vec<Value> = branches
                    .into_iter()
                    .map(|branch| {
                        let name = branch.get("name").cloned().unwrap_or(Value::Null);
                        json!({
                            "id": name,
                            "name": name,
                            "commit": {
                                "id": branch
                                    .pointer("/commit/id")
                                    .cloned()
                                    .unwrap_or(Value::Null),
                            }
                        })
                    })
                    .collect();

                Ok(Value::Array(mapped))
            }
        });
    }

    // gitea.testConnection (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitea.testConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GiteaTestConnectionInput = parse_input(input)?;
                let gitea_id = parsed
                    .gitea_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| TrpcError::bad_request("giteaId is required"))?
                    .to_owned();

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gt."giteaId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&gitea_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found")
                })?;

                let gp_id: String = row.get("gitProviderId");
                let gp_org_id: String = row.get("organizationId");

                assert_git_provider_access(
                    &services.pool,
                    &session.user_id,
                    &org_id,
                    &perms,
                    &gp_id,
                    &gp_org_id,
                )
                .await?;

                let mut creds = load_gitea_credentials(&services, &gitea_id).await?;
                refresh_gitea_token_if_expired(&services, &mut creds).await?;

                let repos = gitea_get_paginated(&creds, "/api/v1/user/repos").await?;
                Ok(Value::String(format!("Found {} repositories", repos.len())))
            }
        });
    }

    // gitea.update (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitea.update", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "gitProviders", "create")?;
                require_sensitive_verification(
                    &services,
                    &session.session_id,
                    is_api_key_request(&ctx),
                )
                .await?;

                let parsed: UpdateGiteaInput = parse_input(input)?;
                if parsed.gitea_id.trim().is_empty() || parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("giteaId and name are required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."userId"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gt."giteaId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitea_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found")
                })?;

                let gp_id: String = existing.get("gitProviderId");
                let gp_org_id: String = existing.get("organizationId");
                let gp_user_id: String = existing.get("userId");

                if gp_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Gitea Provider not found",
                    ));
                }

                if !can_manage_provider_secrets(
                    &session.user_id,
                    &org_id,
                    &perms,
                    &gp_user_id,
                    &gp_org_id,
                ) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the provider owner or an admin can update this Gitea provider",
                    ));
                }

                let gitea_url = normalize_gitea_url(&parsed.gitea_url)?;
                validate_outbound_url(&gitea_url, true).await?;

                let (update_internal_url, internal_url_val) = match parsed.gitea_internal_url {
                    None => (false, None),
                    Some(None) => (true, None),
                    Some(Some(raw)) if raw.trim().is_empty() => (true, None),
                    Some(Some(raw)) => {
                        let normalized = normalize_gitea_url(&raw)?;
                        validate_outbound_url(&normalized, true).await?;
                        (true, Some(normalized))
                    }
                };

                let enc_client_secret =
                    encrypt_double_option_secret(&services, parsed.client_secret)?;
                let (update_client_secret, client_secret_val) = match enc_client_secret {
                    Some(v) => (true, v),
                    None => (false, None),
                };

                let enc_access_token =
                    encrypt_double_option_secret(&services, parsed.access_token)?;
                let (update_access_token, access_token_val) = match enc_access_token {
                    Some(v) => (true, v),
                    None => (false, None),
                };

                let enc_refresh_token =
                    encrypt_double_option_secret(&services, parsed.refresh_token)?;
                let (update_refresh_token, refresh_token_val) = match enc_refresh_token {
                    Some(v) => (true, v),
                    None => (false, None),
                };

                let mut tx = services.pool.begin().await.map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    UPDATE "git_provider"
                    SET "name" = $1
                    WHERE "gitProviderId" = $2 AND "organizationId" = $3
                    "#,
                )
                .bind(parsed.name.trim())
                .bind(&gp_id)
                .bind(&org_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    UPDATE "gitea"
                    SET
                        "giteaUrl" = $1,
                        "giteaInternalUrl" = CASE WHEN $2 THEN $3 ELSE "giteaInternalUrl" END,
                        "client_id" = COALESCE($4, "client_id"),
                        "redirect_uri" = COALESCE($5, "redirect_uri"),
                        "scopes" = COALESCE($6, "scopes"),
                        "expires_at" = COALESCE($7, "expires_at"),
                        "client_secret" = CASE WHEN $8 THEN $9 ELSE "client_secret" END,
                        "access_token" = CASE WHEN $10 THEN $11 ELSE "access_token" END,
                        "refresh_token" = CASE WHEN $12 THEN $13 ELSE "refresh_token" END
                    WHERE "giteaId" = $14 AND "gitProviderId" = $15
                    "#,
                )
                .bind(&gitea_url)
                .bind(update_internal_url)
                .bind(internal_url_val)
                .bind(parsed.client_id)
                .bind(parsed.redirect_uri)
                .bind(parsed.scopes)
                .bind(parsed.expires_at)
                .bind(update_client_secret)
                .bind(client_secret_val)
                .bind(update_access_token)
                .bind(access_token_val)
                .bind(update_refresh_token)
                .bind(refresh_token_val)
                .bind(&parsed.gitea_id)
                .bind(&gp_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({ "success": true }))
            }
        });
    }

    // gitea.getGiteaUrl (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitea.getGiteaUrl", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GiteaIdInput = parse_input(input)?;
                if parsed.gitea_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("Gitea provider ID is required."));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gt."giteaUrl", gp."gitProviderId", gp."organizationId"
                    FROM "gitea" gt
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
                    WHERE gt."giteaId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitea_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitea Provider not found")
                })?;

                let gp_id: String = row.get("gitProviderId");
                let gp_org_id: String = row.get("organizationId");
                let gitea_url: String = row.get("giteaUrl");

                assert_git_provider_access(
                    &services.pool,
                    &session.user_id,
                    &org_id,
                    &perms,
                    &gp_id,
                    &gp_org_id,
                )
                .await?;

                Ok(Value::String(gitea_url))
            }
        });
    }
}
