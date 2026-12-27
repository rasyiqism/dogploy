//! Port of upstream `bitbucket` tRPC router (7 procedures).
//!
//! Security invariants:
//! - `appPassword` and `apiToken` are encrypted with `FieldCipher` (`enc:v1:`)
//!   on write and NEVER returned (neither plaintext nor ciphertext) in any API
//!   response.
//! - Organization scoping and `accessedGitProviders` RBAC are enforced on every
//!   query and mutation; cross-org lookups return `NOT_FOUND`.
//! - `update` enforces `can_manage_provider_secrets` (provider owner or org
//!   admin/owner only) and `require_sensitive_verification`.
//! - Outbound Bitbucket API calls validate every URL (including pagination
//!   `next` links) via `git_http::validate_outbound_url` with same-origin
//!   enforcement and use `git_http::build_http_client` (redirects disabled).
//! - Path segments (`owner`, `repo`, `username`/`workspace`) are validated
//!   before interpolation.
//! - Database transactions are never held across network I/O.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::AUTHORIZATION;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, is_valid_email, map_db_err,
    parse_input, require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, decrypt_secret_opt, validate_outbound_url};
use crate::api::git_provider::{
    assert_git_provider_access, can_manage_provider_secrets, get_accessible_git_provider_ids,
    parse_excluded_repositories,
};

pub const DEFAULT_BITBUCKET_API_URL: &str = "https://api.bitbucket.org";
const BITBUCKET_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PAGINATION_PAGES: usize = 50;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateBitbucketInput {
    #[serde(default)]
    bitbucket_username: Option<String>,
    #[serde(default)]
    bitbucket_email: Option<String>,
    #[serde(default)]
    app_password: Option<String>,
    #[serde(default)]
    api_token: Option<String>,
    #[serde(default)]
    bitbucket_workspace_name: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    git_provider_id: Option<String>,
    auth_id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitbucketIdInput {
    bitbucket_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitbucketBranchesInput {
    owner: String,
    repo: String,
    #[serde(default)]
    bitbucket_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitbucketTestConnectionInput {
    bitbucket_id: String,
    #[serde(default)]
    bitbucket_username: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    bitbucket_email: Option<String>,
    #[serde(default)]
    workspace_name: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    api_token: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    app_password: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateBitbucketInput {
    bitbucket_id: String,
    name: String,
    #[serde(default)]
    bitbucket_username: Option<String>,
    #[serde(default)]
    bitbucket_email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    app_password: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    api_token: Option<Option<String>>,
    #[serde(default)]
    bitbucket_workspace_name: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    organization_id: Option<String>,
}

struct BitbucketCredentials {
    bitbucket_username: Option<String>,
    bitbucket_email: Option<String>,
    app_password: Option<String>,
    api_token: Option<String>,
    bitbucket_workspace_name: Option<String>,
}

impl BitbucketCredentials {
    fn auth_header(&self) -> Result<String, TrpcError> {
        if let Some(api_token) = self.api_token.as_deref().filter(|s| !s.is_empty()) {
            let email = self
                .bitbucket_email
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    TrpcError::bad_request(
                        "Atlassian account email is required when using API token",
                    )
                })?;
            let encoded = STANDARD.encode(format!("{email}:{api_token}").as_bytes());
            return Ok(format!("Basic {encoded}"));
        }

        let username = self
            .bitbucket_username
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TrpcError::bad_request(
                    "Username and app password are required when not using API token",
                )
            })?;
        let app_password = self
            .app_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TrpcError::bad_request(
                    "Username and app password are required when not using API token",
                )
            })?;
        let encoded = STANDARD.encode(format!("{username}:{app_password}").as_bytes());
        Ok(format!("Basic {encoded}"))
    }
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
        return Err(TrpcError::bad_request(format!("Invalid Bitbucket {label}")));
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

async fn load_bitbucket_credentials(
    services: &AppServices,
    bitbucket_id: &str,
) -> Result<BitbucketCredentials, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "bitbucketUsername",
            "bitbucketEmail",
            "appPassword",
            "apiToken",
            "bitbucketWorkspaceName"
        FROM "bitbucket"
        WHERE "bitbucketId" = $1
        LIMIT 1
        "#,
    )
    .bind(bitbucket_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Bitbucket Provider not found"))?;

    let app_password_raw: Option<String> = row.get("appPassword");
    let api_token_raw: Option<String> = row.get("apiToken");

    Ok(BitbucketCredentials {
        bitbucket_username: row.get("bitbucketUsername"),
        bitbucket_email: row.get("bitbucketEmail"),
        app_password: decrypt_secret_opt(&services.cipher, app_password_raw.as_deref())?,
        api_token: decrypt_secret_opt(&services.cipher, api_token_raw.as_deref())?,
        bitbucket_workspace_name: row.get("bitbucketWorkspaceName"),
    })
}

async fn bitbucket_get_paginated(
    creds: &BitbucketCredentials,
    base_url: &str,
    initial_url: String,
    allow_http: bool,
) -> Result<Vec<Value>, TrpcError> {
    let auth_header = creds.auth_header()?;
    let base_parsed =
        Url::parse(base_url).map_err(|_| TrpcError::bad_request("Invalid Bitbucket URL"))?;
    let base_origin = base_parsed.origin();

    let client = build_http_client(BITBUCKET_HTTP_TIMEOUT)?;
    let mut results = Vec::new();
    let mut next_url = Some(initial_url);
    let mut pages = 0usize;

    while let Some(raw_url) = next_url.take() {
        pages += 1;
        if pages > MAX_PAGINATION_PAGES {
            break;
        }

        let validated = validate_outbound_url(&raw_url, allow_http).await?;
        if validated.origin() != base_origin {
            return Err(TrpcError::bad_request(
                "Bitbucket pagination link changed origin",
            ));
        }

        let resp = client
            .get(validated)
            .header(AUTHORIZATION, &auth_header)
            .send()
            .await
            .map_err(|_| TrpcError::bad_request("Failed to reach Bitbucket API"))?;

        if !resp.status().is_success() {
            return Err(TrpcError::bad_request(format!(
                "Failed to fetch from Bitbucket (HTTP {})",
                resp.status().as_u16()
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|_| TrpcError::bad_request("Invalid Bitbucket API response"))?;

        if let Some(arr) = body.get("values").and_then(Value::as_array) {
            results.extend(arr.iter().cloned());
        }

        next_url = body
            .get("next")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }

    Ok(results)
}

/// Fetches repositories for a Bitbucket provider using the supplied API base URL.
/// Production callers pass [`DEFAULT_BITBUCKET_API_URL`] with `allow_http = false`.
pub async fn fetch_bitbucket_repositories_with_base(
    services: &AppServices,
    bitbucket_id: &str,
    base_url: &str,
    allow_http: bool,
) -> Result<Vec<Value>, TrpcError> {
    let creds = load_bitbucket_credentials(services, bitbucket_id).await?;
    let target = creds
        .bitbucket_workspace_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            creds
                .bitbucket_username
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        })
        .ok_or_else(|| {
            TrpcError::bad_request("Bitbucket username or workspace name is required")
        })?;
    let target = validate_path_segment(target, "workspace")?;

    let initial_url = format!(
        "{}/2.0/repositories/{}?pagelen=100",
        base_url.trim_end_matches('/'),
        urlencoding::encode(&target)
    );
    let values = bitbucket_get_paginated(&creds, base_url, initial_url, allow_http).await?;

    let mapped = values
        .into_iter()
        .map(|repo| {
            json!({
                "uuid": repo.get("uuid").cloned().unwrap_or(Value::Null),
                "name": repo.get("name").cloned().unwrap_or(Value::Null),
                "url": repo.pointer("/links/html/href").cloned().unwrap_or(Value::Null),
                "slug": repo.get("slug").cloned().unwrap_or(Value::Null),
                "owner": {
                    "username": repo.pointer("/workspace/slug").cloned().unwrap_or(Value::Null),
                }
            })
        })
        .collect();
    Ok(mapped)
}

/// Fetches branches for a Bitbucket repository using the supplied API base URL.
/// Production callers pass [`DEFAULT_BITBUCKET_API_URL`] with `allow_http = false`.
pub async fn fetch_bitbucket_branches_with_base(
    services: &AppServices,
    bitbucket_id: &str,
    owner: &str,
    repo: &str,
    base_url: &str,
    allow_http: bool,
) -> Result<Vec<Value>, TrpcError> {
    let owner = validate_path_segment(owner, "owner")?;
    let repo = validate_path_segment(repo, "repo")?;
    let creds = load_bitbucket_credentials(services, bitbucket_id).await?;

    let initial_url = format!(
        "{}/2.0/repositories/{}/{}/refs/branches?pagelen=100",
        base_url.trim_end_matches('/'),
        urlencoding::encode(&owner),
        urlencoding::encode(&repo),
    );
    let values = bitbucket_get_paginated(&creds, base_url, initial_url, allow_http).await?;

    let mapped = values
        .into_iter()
        .map(|branch| {
            json!({
                "name": branch.get("name").cloned().unwrap_or(Value::Null),
                "commit": {
                    "sha": branch.pointer("/target/hash").cloned().unwrap_or(Value::Null),
                }
            })
        })
        .collect();
    Ok(mapped)
}

fn validate_optional_email(email: Option<&str>) -> Result<Option<String>, TrpcError> {
    let Some(trimmed) = email.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_valid_email(trimmed) {
        return Err(TrpcError::bad_request("Invalid bitbucketEmail"));
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // bitbucket.create (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("bitbucket.create", move |input, ctx| {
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

                let parsed: CreateBitbucketInput = parse_input(input)?;
                if parsed.name.trim().is_empty() || parsed.auth_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("name and authId are required"));
                }

                let email = validate_optional_email(parsed.bitbucket_email.as_deref())?;
                let enc_app_password = encrypt_optional_secret(&services, parsed.app_password)?;
                let enc_api_token = encrypt_optional_secret(&services, parsed.api_token)?;

                let gp_id = generate_id();
                let bitbucket_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                let mut tx = services.pool.begin().await.map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "git_provider" (
                        "gitProviderId", "name", "providerType", "createdAt",
                        "organizationId", "userId", "sharedWithOrganization", "excludedRepositories"
                    )
                    VALUES ($1, $2, 'bitbucket', $3, $4, $5, false, '[]'::jsonb)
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
                    INSERT INTO "bitbucket" (
                        "bitbucketId", "bitbucketUsername", "bitbucketEmail",
                        "appPassword", "apiToken", "bitbucketWorkspaceName", "gitProviderId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7)
                    "#,
                )
                .bind(&bitbucket_id)
                .bind(parsed.bitbucket_username.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .bind(email)
                .bind(enc_app_password)
                .bind(enc_api_token)
                .bind(
                    parsed
                        .bitbucket_workspace_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                )
                .bind(&gp_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(Value::Null)
            }
        });
    }

    // bitbucket.one (query)
    {
        let services = Arc::clone(&services);
        router.register_query("bitbucket.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: BitbucketIdInput = parse_input(input)?;
                if parsed.bitbucket_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("bitbucketId is required"));
                }

                // Never select or return `appPassword` or `apiToken`.
                let row = sqlx::query(
                    r#"
                    SELECT
                        bb."bitbucketId",
                        bb."bitbucketUsername",
                        bb."bitbucketEmail",
                        bb."bitbucketWorkspaceName",
                        bb."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "bitbucket" bb
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = bb."gitProviderId"
                    WHERE bb."bitbucketId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.bitbucket_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Bitbucket Provider not found")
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
                    "bitbucketId": row.get::<String, _>("bitbucketId"),
                    "bitbucketUsername": row.get::<Option<String>, _>("bitbucketUsername"),
                    "bitbucketEmail": row.get::<Option<String>, _>("bitbucketEmail"),
                    "appPassword": Value::Null,
                    "apiToken": Value::Null,
                    "bitbucketWorkspaceName": row.get::<Option<String>, _>("bitbucketWorkspaceName"),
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

    // bitbucket.bitbucketProviders (query)
    {
        let services = Arc::clone(&services);
        router.register_query("bitbucket.bitbucketProviders", move |_input, ctx| {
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
                        bb."bitbucketId",
                        gp."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "bitbucket" bb
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = bb."gitProviderId"
                    WHERE gp."organizationId" = $1
                      AND gp."gitProviderId" = ANY($2)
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
                            "bitbucketId": r.get::<String, _>("bitbucketId"),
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

    // bitbucket.getBitbucketRepositories (query)
    {
        let services = Arc::clone(&services);
        router.register_query("bitbucket.getBitbucketRepositories", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: BitbucketIdInput = parse_input(input)?;
                if parsed.bitbucket_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("bitbucketId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."excludedRepositories"
                    FROM "bitbucket" bb
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = bb."gitProviderId"
                    WHERE bb."bitbucketId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.bitbucket_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Bitbucket Provider not found")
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

                let repos = fetch_bitbucket_repositories_with_base(
                    &services,
                    &parsed.bitbucket_id,
                    DEFAULT_BITBUCKET_API_URL,
                    false,
                )
                .await?;

                let excluded_ids: HashSet<String> = parse_excluded_repositories(&excluded_raw)
                    .into_iter()
                    .map(|r| r.id)
                    .collect();

                if excluded_ids.is_empty() {
                    return Ok(Value::Array(repos));
                }

                let filtered: Vec<Value> = repos
                    .into_iter()
                    .filter(|repo| {
                        let uuid = repo.get("uuid").and_then(Value::as_str);
                        !uuid.is_some_and(|id| excluded_ids.contains(id))
                    })
                    .collect();

                Ok(Value::Array(filtered))
            }
        });
    }

    // bitbucket.getBitbucketBranches (query)
    {
        let services = Arc::clone(&services);
        router.register_query("bitbucket.getBitbucketBranches", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: BitbucketBranchesInput = parse_input(input)?;
                validate_path_segment(&parsed.owner, "owner")?;
                validate_path_segment(&parsed.repo, "repo")?;

                let Some(bitbucket_id) = parsed.bitbucket_id.filter(|s| !s.trim().is_empty()) else {
                    return Ok(json!([]));
                };

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "bitbucket" bb
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = bb."gitProviderId"
                    WHERE bb."bitbucketId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&bitbucket_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Bitbucket Provider not found")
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

                let branches = fetch_bitbucket_branches_with_base(
                    &services,
                    &bitbucket_id,
                    &parsed.owner,
                    &parsed.repo,
                    DEFAULT_BITBUCKET_API_URL,
                    false,
                )
                .await?;
                Ok(Value::Array(branches))
            }
        });
    }

    // bitbucket.testConnection (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("bitbucket.testConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: BitbucketTestConnectionInput = parse_input(input)?;
                if parsed.bitbucket_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("bitbucketId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "bitbucket" bb
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = bb."gitProviderId"
                    WHERE bb."bitbucketId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.bitbucket_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Bitbucket Provider not found")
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

                let creds = load_bitbucket_credentials(&services, &parsed.bitbucket_id).await?;
                let target = parsed
                    .workspace_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        parsed
                            .bitbucket_username
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .or_else(|| {
                        creds
                            .bitbucket_workspace_name
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .or_else(|| {
                        creds
                            .bitbucket_username
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .ok_or_else(|| {
                        TrpcError::bad_request("Bitbucket username or workspace name is required")
                    })?;
                let target = validate_path_segment(target, "workspace")?;

                let initial_url = format!(
                    "{DEFAULT_BITBUCKET_API_URL}/2.0/repositories/{}",
                    urlencoding::encode(&target)
                );
                let values = bitbucket_get_paginated(
                    &creds,
                    DEFAULT_BITBUCKET_API_URL,
                    initial_url,
                    false,
                )
                .await?;

                Ok(Value::String(format!(
                    "Found {} repositories",
                    values.len()
                )))
            }
        });
    }

    // bitbucket.update (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("bitbucket.update", move |input, ctx| {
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

                let parsed: UpdateBitbucketInput = parse_input(input)?;
                if parsed.bitbucket_id.trim().is_empty() || parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("bitbucketId and name are required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."userId"
                    FROM "bitbucket" bb
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = bb."gitProviderId"
                    WHERE bb."bitbucketId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.bitbucket_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Bitbucket Provider not found")
                })?;

                let gp_id: String = existing.get("gitProviderId");
                let gp_org_id: String = existing.get("organizationId");
                let gp_user_id: String = existing.get("userId");

                if gp_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Bitbucket Provider not found",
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
                        "Only the provider owner or an admin can update this Bitbucket provider",
                    ));
                }

                let email = validate_optional_email(parsed.bitbucket_email.as_deref())?;
                let enc_app_password =
                    encrypt_double_option_secret(&services, parsed.app_password)?;
                let enc_api_token = encrypt_double_option_secret(&services, parsed.api_token)?;

                let (update_app_password, app_password_val) = match enc_app_password {
                    Some(v) => (true, v),
                    None => (false, None),
                };
                let (update_api_token, api_token_val) = match enc_api_token {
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

                let updated = sqlx::query(
                    r#"
                    UPDATE "bitbucket"
                    SET
                        "bitbucketUsername" = COALESCE($1, "bitbucketUsername"),
                        "bitbucketEmail" = COALESCE($2, "bitbucketEmail"),
                        "bitbucketWorkspaceName" = COALESCE($3, "bitbucketWorkspaceName"),
                        "appPassword" = CASE WHEN $4 THEN $5 ELSE "appPassword" END,
                        "apiToken" = CASE WHEN $6 THEN $7 ELSE "apiToken" END
                    WHERE "bitbucketId" = $8 AND "gitProviderId" = $9
                    RETURNING
                        "bitbucketId",
                        "bitbucketUsername",
                        "bitbucketEmail",
                        "bitbucketWorkspaceName",
                        "gitProviderId"
                    "#,
                )
                .bind(parsed.bitbucket_username)
                .bind(email)
                .bind(parsed.bitbucket_workspace_name)
                .bind(update_app_password)
                .bind(app_password_val)
                .bind(update_api_token)
                .bind(api_token_val)
                .bind(&parsed.bitbucket_id)
                .bind(&gp_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "bitbucketId": updated.get::<String, _>("bitbucketId"),
                    "bitbucketUsername": updated.get::<Option<String>, _>("bitbucketUsername"),
                    "bitbucketEmail": updated.get::<Option<String>, _>("bitbucketEmail"),
                    "appPassword": Value::Null,
                    "apiToken": Value::Null,
                    "bitbucketWorkspaceName": updated.get::<Option<String>, _>("bitbucketWorkspaceName"),
                    "gitProviderId": updated.get::<String, _>("gitProviderId"),
                }))
            }
        });
    }
}
