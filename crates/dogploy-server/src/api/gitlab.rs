//! Port of upstream `gitlab` tRPC router (7 procedures).
//!
//! Security invariants:
//! - `secret`, `access_token`, and `refresh_token` are encrypted with
//!   `FieldCipher` (`enc:v1:`) on write and NEVER returned (neither plaintext
//!   nor ciphertext) in any API response.
//! - Organization scoping and `accessedGitProviders` RBAC are enforced on every
//!   query and mutation; cross-org lookups return `NOT_FOUND`.
//! - `update` enforces `can_manage_provider_secrets` (provider owner or org
//!   admin/owner only) and `require_sensitive_verification`.
//! - Self-hosted `gitlabUrl` and `gitlabInternalUrl` allow `http://` and
//!   `https://` but are validated via `git_http::validate_outbound_url`
//!   (blocking metadata endpoints, NAT64-embedded metadata, and non-canonical
//!   numeric IPv4; allowing RFC1918/LAN, loopback, and Tailscale).
//! - Outbound GitLab API calls use `git_http::build_http_client` (redirects
//!   disabled), enforce same-origin checks on pagination, and never hold a DB
//!   transaction across network I/O.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::AUTHORIZATION;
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

const GITLAB_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PAGINATION_PAGES: usize = 50;
const PER_PAGE: usize = 100;
const TOKEN_REFRESH_MARGIN_SECS: i64 = 60;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGitlabInput {
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    group_name: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    git_provider_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    auth_id: String,
    name: String,
    gitlab_url: String,
    #[serde(default)]
    gitlab_internal_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitlabIdInput {
    gitlab_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitlabBranchesInput {
    #[serde(default)]
    id: Option<i64>,
    #[allow(dead_code)]
    #[serde(default)]
    owner: String,
    #[allow(dead_code)]
    #[serde(default)]
    repo: String,
    #[serde(default)]
    gitlab_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitlabTestConnectionInput {
    gitlab_id: String,
    #[serde(default)]
    group_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGitlabInput {
    gitlab_id: String,
    name: String,
    gitlab_url: String,
    #[allow(dead_code)]
    #[serde(default)]
    git_provider_id: Option<String>,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    secret: Option<Option<String>>,
    #[serde(default)]
    group_name: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    gitlab_internal_url: Option<Option<String>>,
}

struct GitlabCredentials {
    gitlab_id: String,
    gitlab_url: String,
    gitlab_internal_url: Option<String>,
    application_id: Option<String>,
    secret: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    group_name: Option<String>,
    expires_at: Option<i32>,
}

impl GitlabCredentials {
    fn base_url(&self) -> &str {
        let candidate = self
            .gitlab_internal_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.gitlab_url);
        candidate.trim_end_matches('/')
    }
}

/// Normalizes a GitLab base URL (`http://` or `https://`), rejecting userinfo,
/// invalid schemes, and trailing slashes.
pub fn normalize_gitlab_url(raw: &str) -> Result<String, TrpcError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("gitlabUrl is required"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| TrpcError::bad_request("Invalid GitLab URL"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(TrpcError::bad_request(
                "GitLab URL must use http or https",
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TrpcError::bad_request(
            "GitLab URL must not contain credentials",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(TrpcError::bad_request("Invalid GitLab URL"));
    }
    Ok(trimmed.to_owned())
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

async fn load_gitlab_credentials(
    services: &AppServices,
    gitlab_id: &str,
) -> Result<GitlabCredentials, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "gitlabId",
            "gitlabUrl",
            "gitlabInternalUrl",
            "application_id",
            "secret",
            "access_token",
            "refresh_token",
            "group_name",
            "expires_at"
        FROM "gitlab"
        WHERE "gitlabId" = $1
        LIMIT 1
        "#,
    )
    .bind(gitlab_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Gitlab Provider not found"))?;

    let secret_raw: Option<String> = row.get("secret");
    let access_raw: Option<String> = row.get("access_token");
    let refresh_raw: Option<String> = row.get("refresh_token");

    Ok(GitlabCredentials {
        gitlab_id: row.get("gitlabId"),
        gitlab_url: row.get("gitlabUrl"),
        gitlab_internal_url: row.get("gitlabInternalUrl"),
        application_id: row.get("application_id"),
        secret: decrypt_secret_opt(&services.cipher, secret_raw.as_deref())?,
        access_token: decrypt_secret_opt(&services.cipher, access_raw.as_deref())?,
        refresh_token: decrypt_secret_opt(&services.cipher, refresh_raw.as_deref())?,
        group_name: row.get("group_name"),
        expires_at: row.get("expires_at"),
    })
}

async fn refresh_gitlab_token_if_expired(
    services: &AppServices,
    creds: &mut GitlabCredentials,
) -> Result<(), TrpcError> {
    let now = Utc::now().timestamp();
    if let Some(expires_at) = creds.expires_at {
        if now + TOKEN_REFRESH_MARGIN_SECS < i64::from(expires_at) {
            return Ok(());
        }
    } else if creds.access_token.is_some() {
        return Ok(());
    }

    let Some(refresh_token) = creds.refresh_token.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(client_id) = creds.application_id.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(client_secret) = creds.secret.clone().filter(|s| !s.is_empty()) else {
        return Ok(());
    };

    let base_url = normalize_gitlab_url(creds.base_url())?;
    let token_url = format!("{base_url}/oauth/token");
    let validated = validate_outbound_url(&token_url, true).await?;

    let client = build_http_client(GITLAB_HTTP_TIMEOUT)?;
    let resp = client
        .post(validated)
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
        .send()
        .await
        .map_err(|_| TrpcError::bad_request("Failed to refresh GitLab token"))?;

    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Failed to refresh GitLab token (HTTP {})",
            resp.status().as_u16()
        )));
    }

    let data: Value = resp
        .json()
        .await
        .map_err(|_| TrpcError::bad_request("Invalid GitLab token refresh response"))?;

    let new_access = data
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| TrpcError::bad_request("GitLab refresh response missing access_token"))?;
    let new_refresh = data
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let new_expires = data
        .get("expires_in")
        .and_then(Value::as_i64)
        .and_then(|secs| i32::try_from(Utc::now().timestamp() + secs).ok());

    let enc_access = services.cipher.encrypt(&new_access).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt access token",
        )
    })?;
    let enc_refresh = match new_refresh.as_deref() {
        Some(rt) if !rt.is_empty() => Some(services.cipher.encrypt(rt).map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to encrypt refresh token",
            )
        })?),
        _ => None,
    };

    sqlx::query(
        r#"
        UPDATE "gitlab"
        SET
            "access_token" = $1,
            "refresh_token" = COALESCE($2, "refresh_token"),
            "expires_at" = $3
        WHERE "gitlabId" = $4
        "#,
    )
    .bind(&enc_access)
    .bind(&enc_refresh)
    .bind(new_expires)
    .bind(&creds.gitlab_id)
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

async fn gitlab_get_paginated(
    creds: &GitlabCredentials,
    path_and_query_prefix: &str,
) -> Result<Vec<Value>, TrpcError> {
    let access_token = creds
        .access_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TrpcError::bad_request("GitLab provider is not configured"))?;

    let base_url = normalize_gitlab_url(creds.base_url())?;
    let base_validated = validate_outbound_url(&base_url, true).await?;
    let base_origin = base_validated.origin();

    let client = build_http_client(GITLAB_HTTP_TIMEOUT)?;
    let mut results = Vec::new();
    let mut page = 1usize;

    loop {
        if page > MAX_PAGINATION_PAGES {
            break;
        }

        let sep = if path_and_query_prefix.contains('?') {
            '&'
        } else {
            '?'
        };
        let raw_url = format!("{base_url}{path_and_query_prefix}{sep}page={page}&per_page={PER_PAGE}");
        let validated = validate_outbound_url(&raw_url, true).await?;
        if validated.origin() != base_origin {
            return Err(TrpcError::bad_request(
                "GitLab pagination URL changed origin",
            ));
        }

        let resp = client
            .get(validated)
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .send()
            .await
            .map_err(|_| TrpcError::bad_request("Failed to reach GitLab API"))?;

        if !resp.status().is_success() {
            return Err(TrpcError::bad_request(format!(
                "Failed to fetch from GitLab (HTTP {})",
                resp.status().as_u16()
            )));
        }

        let total = resp
            .headers()
            .get("x-total")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());

        let items: Vec<Value> = resp
            .json()
            .await
            .map_err(|_| TrpcError::bad_request("Invalid GitLab API response"))?;

        if items.is_empty() {
            break;
        }

        results.extend(items);
        page += 1;

        if let Some(t) = total {
            if results.len() >= t {
                break;
            }
        }
    }

    Ok(results)
}

fn filter_gitlab_projects(projects: Vec<Value>, group_name: Option<&str>) -> Vec<Value> {
    let group_trimmed = group_name.map(str::trim).filter(|s| !s.is_empty());
    let group_prefixes: Vec<String> = group_trimmed
        .map(|g| {
            g.split(',')
                .map(|part| part.trim().trim_end_matches('/').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    projects
        .into_iter()
        .filter(|repo| {
            let ns = repo.get("namespace");
            if !group_prefixes.is_empty() {
                let full_path = ns
                    .and_then(|n| n.get("full_path"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                group_prefixes.iter().any(|prefix| {
                    full_path == *prefix || full_path.starts_with(&format!("{prefix}/"))
                })
            } else {
                ns.and_then(|n| n.get("kind")).and_then(Value::as_str) == Some("user")
            }
        })
        .collect()
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // gitlab.create (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitlab.create", move |input, ctx| {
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

                let parsed: CreateGitlabInput = parse_input(input)?;
                if parsed.name.trim().is_empty() || parsed.auth_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("name and authId are required"));
                }

                let gitlab_url = normalize_gitlab_url(&parsed.gitlab_url)?;
                validate_outbound_url(&gitlab_url, true).await?;

                let gitlab_internal_url = match parsed
                    .gitlab_internal_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => {
                        let normalized = normalize_gitlab_url(raw)?;
                        validate_outbound_url(&normalized, true).await?;
                        Some(normalized)
                    }
                    None => None,
                };

                let enc_secret = encrypt_optional_secret(&services, parsed.secret)?;
                let gp_id = generate_id();
                let gitlab_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                let mut tx = services.pool.begin().await.map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "git_provider" (
                        "gitProviderId", "name", "providerType", "createdAt",
                        "organizationId", "userId", "sharedWithOrganization", "excludedRepositories"
                    )
                    VALUES ($1, $2, 'gitlab', $3, $4, $5, false, '[]'::jsonb)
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
                    INSERT INTO "gitlab" (
                        "gitlabId", "gitlabUrl", "gitlabInternalUrl", "application_id",
                        "redirect_uri", "secret", "group_name", "gitProviderId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    "#,
                )
                .bind(&gitlab_id)
                .bind(&gitlab_url)
                .bind(&gitlab_internal_url)
                .bind(parsed.application_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .bind(parsed.redirect_uri.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .bind(&enc_secret)
                .bind(parsed.group_name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .bind(&gp_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(Value::Null)
            }
        });
    }

    // gitlab.one (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitlab.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GitlabIdInput = parse_input(input)?;
                if parsed.gitlab_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitlabId is required"));
                }

                // Never select or return secret columns (`secret`, `access_token`, `refresh_token`).
                let row = sqlx::query(
                    r#"
                    SELECT
                        gl."gitlabId",
                        gl."gitlabUrl",
                        gl."gitlabInternalUrl",
                        gl."application_id",
                        gl."redirect_uri",
                        gl."group_name",
                        gl."expires_at",
                        gl."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "gitlab" gl
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
                    WHERE gl."gitlabId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitlab_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitlab Provider not found")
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
                    "gitlabId": row.get::<String, _>("gitlabId"),
                    "gitlabUrl": row.get::<String, _>("gitlabUrl"),
                    "gitlabInternalUrl": row.get::<Option<String>, _>("gitlabInternalUrl"),
                    "applicationId": row.get::<Option<String>, _>("application_id"),
                    "redirectUri": row.get::<Option<String>, _>("redirect_uri"),
                    "secret": Value::Null,
                    "accessToken": Value::Null,
                    "refreshToken": Value::Null,
                    "groupName": row.get::<Option<String>, _>("group_name"),
                    "expiresAt": row.get::<Option<i32>, _>("expires_at"),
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

    // gitlab.gitlabProviders (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitlab.gitlabProviders", move |_input, ctx| {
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
                        gl."gitlabId",
                        gl."gitlabUrl",
                        gp."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "gitlab" gl
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
                    WHERE gp."organizationId" = $1
                      AND gp."gitProviderId" = ANY($2)
                      AND gl."access_token" IS NOT NULL
                      AND gl."access_token" <> ''
                      AND gl."refresh_token" IS NOT NULL
                      AND gl."refresh_token" <> ''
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
                            "gitlabId": r.get::<String, _>("gitlabId"),
                            "gitlabUrl": r.get::<String, _>("gitlabUrl"),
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

    // gitlab.getGitlabRepositories (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitlab.getGitlabRepositories", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GitlabIdInput = parse_input(input)?;
                if parsed.gitlab_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitlabId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."excludedRepositories"
                    FROM "gitlab" gl
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
                    WHERE gl."gitlabId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitlab_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitlab Provider not found")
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

                let mut creds = load_gitlab_credentials(&services, &parsed.gitlab_id).await?;
                refresh_gitlab_token_if_expired(&services, &mut creds).await?;

                let projects =
                    gitlab_get_paginated(&creds, "/api/v4/projects?membership=true").await?;
                let filtered = filter_gitlab_projects(projects, creds.group_name.as_deref());

                let excluded_ids: HashSet<String> = parse_excluded_repositories(&excluded_raw)
                    .into_iter()
                    .map(|r| r.id)
                    .collect();

                let mapped: Vec<Value> = filtered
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
                            "url": repo.get("path_with_namespace").cloned().unwrap_or(Value::Null),
                            "owner": {
                                "username": repo
                                    .pointer("/namespace/path")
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

    // gitlab.getGitlabBranches (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitlab.getGitlabBranches", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GitlabBranchesInput = parse_input(input)?;

                let Some(gitlab_id) = parsed.gitlab_id.filter(|s| !s.trim().is_empty()) else {
                    return Ok(json!([]));
                };
                let Some(project_id) = parsed.id.filter(|id| *id > 0) else {
                    return Ok(json!([]));
                };

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "gitlab" gl
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
                    WHERE gl."gitlabId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&gitlab_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitlab Provider not found")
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

                let mut creds = load_gitlab_credentials(&services, &gitlab_id).await?;
                refresh_gitlab_token_if_expired(&services, &mut creds).await?;
                let path = format!("/api/v4/projects/{project_id}/repository/branches");
                let branches = gitlab_get_paginated(&creds, &path).await?;
                Ok(Value::Array(branches))
            }
        });
    }

    // gitlab.testConnection (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitlab.testConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GitlabTestConnectionInput = parse_input(input)?;
                if parsed.gitlab_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitlabId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "gitlab" gl
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
                    WHERE gl."gitlabId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitlab_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitlab Provider not found")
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

                let mut creds = load_gitlab_credentials(&services, &parsed.gitlab_id).await?;
                refresh_gitlab_token_if_expired(&services, &mut creds).await?;

                let projects =
                    gitlab_get_paginated(&creds, "/api/v4/projects?membership=true").await?;
                let filtered = filter_gitlab_projects(projects, parsed.group_name.as_deref());
                Ok(Value::String(format!(
                    "Found {} repositories",
                    filtered.len()
                )))
            }
        });
    }

    // gitlab.update (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitlab.update", move |input, ctx| {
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

                let parsed: UpdateGitlabInput = parse_input(input)?;
                if parsed.gitlab_id.trim().is_empty() || parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitlabId and name are required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."userId"
                    FROM "gitlab" gl
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
                    WHERE gl."gitlabId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.gitlab_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Gitlab Provider not found")
                })?;

                let gp_id: String = existing.get("gitProviderId");
                let gp_org_id: String = existing.get("organizationId");
                let gp_user_id: String = existing.get("userId");

                if gp_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Gitlab Provider not found",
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
                        "Only the provider owner or an admin can update this GitLab provider",
                    ));
                }

                let gitlab_url = normalize_gitlab_url(&parsed.gitlab_url)?;
                validate_outbound_url(&gitlab_url, true).await?;

                let (update_internal_url, internal_url_val) = match parsed.gitlab_internal_url {
                    None => (false, None),
                    Some(None) => (true, None),
                    Some(Some(raw)) if raw.trim().is_empty() => (true, None),
                    Some(Some(raw)) => {
                        let normalized = normalize_gitlab_url(&raw)?;
                        validate_outbound_url(&normalized, true).await?;
                        (true, Some(normalized))
                    }
                };

                let enc_secret = encrypt_double_option_secret(&services, parsed.secret)?;
                let (update_secret, secret_val) = match enc_secret {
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
                    UPDATE "gitlab"
                    SET
                        "gitlabUrl" = $1,
                        "gitlabInternalUrl" = CASE WHEN $2 THEN $3 ELSE "gitlabInternalUrl" END,
                        "application_id" = COALESCE($4, "application_id"),
                        "redirect_uri" = COALESCE($5, "redirect_uri"),
                        "group_name" = COALESCE($6, "group_name"),
                        "secret" = CASE WHEN $7 THEN $8 ELSE "secret" END
                    WHERE "gitlabId" = $9 AND "gitProviderId" = $10
                    "#,
                )
                .bind(&gitlab_url)
                .bind(update_internal_url)
                .bind(internal_url_val)
                .bind(parsed.application_id)
                .bind(parsed.redirect_uri)
                .bind(parsed.group_name)
                .bind(update_secret)
                .bind(secret_val)
                .bind(&parsed.gitlab_id)
                .bind(&gp_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(Value::Null)
            }
        });
    }
}
