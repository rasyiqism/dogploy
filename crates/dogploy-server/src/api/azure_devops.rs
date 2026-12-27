//! Port of upstream `azureDevops` tRPC router (7 procedures).
//!
//! Security invariants:
//! - `personalAccessToken` is encrypted with `FieldCipher` (`enc:v1:`) on
//!   write and NEVER returned (neither plaintext nor ciphertext) in any API
//!   response.
//! - Organization scoping and `accessedGitProviders` RBAC are enforced on every
//!   query and mutation; cross-org lookups return `NOT_FOUND`.
//! - `update` enforces `can_manage_provider_secrets` (provider owner or org
//!   admin/owner only) and `require_sensitive_verification`.
//! - Self-hosted Azure DevOps Server `organizationUrl` allows `http://` and
//!   `https://` but is validated via `git_http::validate_outbound_url`
//!   (blocking metadata endpoints, NAT64-embedded metadata, and non-canonical
//!   numeric IPv4; allowing RFC1918/LAN, loopback, and Tailscale).
//! - Outbound Azure DevOps API calls use `git_http::build_http_client`
//!   (redirects disabled), enforce same-origin checks, validate path segments
//!   before interpolation, handle HTTP 203 (Azure invalid PAT response), and
//!   never hold a DB transaction across network I/O.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    generate_id, is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, decrypt_secret_opt, validate_outbound_url};
use crate::api::git_provider::{
    assert_git_provider_access, can_manage_provider_secrets, get_accessible_git_provider_ids,
};

// 5.0 is the newest version Azure DevOps Server 2019 understands.
const AZURE_API_VERSION: &str = "5.0";
const AZURE_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateAzureDevopsInput {
    name: String,
    organization_url: String,
    personal_access_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AzureDevopsIdInput {
    azure_devops_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AzureDevopsBranchesInput {
    #[serde(default)]
    azure_devops_id: Option<String>,
    project: String,
    repository: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestAzureDevopsConnectionInput {
    #[serde(default)]
    azure_devops_id: Option<String>,
    organization_url: String,
    #[serde(default)]
    personal_access_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateAzureDevopsInput {
    azure_devops_id: String,
    name: String,
    organization_url: String,
    #[serde(default)]
    personal_access_token: Option<String>,
}

/// Normalizes an Azure DevOps organization URL (`http://` or `https://`),
/// rejecting userinfo, invalid schemes, empty hosts, and trailing slashes.
pub fn normalize_organization_url(raw: &str) -> Result<String, TrpcError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("organizationUrl is required"));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| TrpcError::bad_request("Invalid Azure DevOps URL"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(TrpcError::bad_request(
                "Azure DevOps URL must use http or https",
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TrpcError::bad_request(
            "Azure DevOps URL must not contain credentials",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(TrpcError::bad_request("Invalid Azure DevOps URL"));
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
        return Err(TrpcError::bad_request(format!(
            "Invalid Azure DevOps {label}"
        )));
    }
    Ok(s.to_owned())
}

async fn load_azure_credentials(
    services: &AppServices,
    azure_devops_id: &str,
) -> Result<(String, String), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT "organizationUrl", "personalAccessToken"
        FROM "azure_devops"
        WHERE "azureDevopsId" = $1
        LIMIT 1
        "#,
    )
    .bind(azure_devops_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| {
        TrpcError::new(TrpcErrorCode::NotFound, "Azure DevOps Provider not found")
    })?;

    let org_url: String = row.get("organizationUrl");
    let pat_raw: String = row.get("personalAccessToken");
    let pat = decrypt_secret_opt(&services.cipher, Some(pat_raw.as_str()))?
        .ok_or_else(|| TrpcError::bad_request("Personal Access Token is required"))?;

    Ok((org_url, pat))
}

async fn azure_fetch(
    organization_url: &str,
    personal_access_token: &str,
    path: &str,
) -> Result<Value, TrpcError> {
    let base_url = normalize_organization_url(organization_url)?;
    let base_validated = validate_outbound_url(&base_url, true).await?;
    let base_origin = base_validated.origin();

    let sep = if path.contains('?') { '&' } else { '?' };
    let full_url = format!("{base_url}{path}{sep}api-version={AZURE_API_VERSION}");
    let validated = validate_outbound_url(&full_url, true).await?;
    if validated.origin() != base_origin {
        return Err(TrpcError::bad_request(
            "Azure DevOps request URL changed origin",
        ));
    }

    let basic = STANDARD.encode(format!(":{personal_access_token}").as_bytes());
    let client = build_http_client(AZURE_HTTP_TIMEOUT)?;
    let resp = client
        .get(validated)
        .header(ACCEPT, "application/json")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .send()
        .await
        .map_err(|_| TrpcError::bad_request("Failed to reach Azure DevOps API"))?;

    // Azure answers an invalid PAT with a 203 sign-in HTML page instead of 401.
    if resp.status().as_u16() == 203 {
        return Err(TrpcError::bad_request(
            "Azure DevOps rejected the Personal Access Token",
        ));
    }
    if !resp.status().is_success() {
        return Err(TrpcError::bad_request(format!(
            "Azure DevOps request failed: {}",
            resp.status().as_u16()
        )));
    }

    resp.json()
        .await
        .map_err(|_| TrpcError::bad_request("Invalid Azure DevOps API response"))
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // azureDevops.create (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("azureDevops.create", move |input, ctx| {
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

                let parsed: CreateAzureDevopsInput = parse_input(input)?;
                if parsed.name.trim().is_empty() || parsed.personal_access_token.is_empty() {
                    return Err(TrpcError::bad_request(
                        "name and personalAccessToken are required",
                    ));
                }

                let organization_url = normalize_organization_url(&parsed.organization_url)?;
                validate_outbound_url(&organization_url, true).await?;

                let enc_pat = services
                    .cipher
                    .encrypt(&parsed.personal_access_token)
                    .map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to encrypt secret",
                        )
                    })?;

                let gp_id = generate_id();
                let azure_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                let mut tx = services.pool.begin().await.map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO "git_provider" (
                        "gitProviderId", "name", "providerType", "createdAt",
                        "organizationId", "userId", "sharedWithOrganization", "excludedRepositories"
                    )
                    VALUES ($1, $2, 'azure-devops', $3, $4, $5, false, '[]'::jsonb)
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
                    INSERT INTO "azure_devops" (
                        "azureDevopsId", "organizationUrl", "personalAccessToken", "gitProviderId"
                    )
                    VALUES ($1, $2, $3, $4)
                    "#,
                )
                .bind(&azure_id)
                .bind(&organization_url)
                .bind(&enc_pat)
                .bind(&gp_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(Value::Null)
            }
        });
    }

    // azureDevops.one (query)
    {
        let services = Arc::clone(&services);
        router.register_query("azureDevops.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: AzureDevopsIdInput = parse_input(input)?;
                if parsed.azure_devops_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("azureDevopsId is required"));
                }

                // Never select or return `personalAccessToken`.
                let row = sqlx::query(
                    r#"
                    SELECT
                        az."azureDevopsId",
                        az."organizationUrl",
                        az."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "azure_devops" az
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = az."gitProviderId"
                    WHERE az."azureDevopsId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.azure_devops_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Azure DevOps Provider not found")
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
                    "azureDevopsId": row.get::<String, _>("azureDevopsId"),
                    "organizationUrl": row.get::<String, _>("organizationUrl"),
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

    // azureDevops.azureDevopsProviders (query)
    {
        let services = Arc::clone(&services);
        router.register_query("azureDevops.azureDevopsProviders", move |_input, ctx| {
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
                        az."azureDevopsId",
                        gp."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "azure_devops" az
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = az."gitProviderId"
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
                            "azureDevopsId": r.get::<String, _>("azureDevopsId"),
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

    // azureDevops.getRepositories (query)
    {
        let services = Arc::clone(&services);
        router.register_query("azureDevops.getRepositories", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: AzureDevopsIdInput = parse_input(input)?;
                if parsed.azure_devops_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("azureDevopsId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "azure_devops" az
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = az."gitProviderId"
                    WHERE az."azureDevopsId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.azure_devops_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Azure DevOps Provider not found")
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

                let (org_url, pat) =
                    load_azure_credentials(&services, &parsed.azure_devops_id).await?;
                let data = azure_fetch(&org_url, &pat, "/_apis/git/repositories").await?;

                let repos = data
                    .get("value")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|repo| {
                                json!({
                                    "id": repo.get("id").cloned().unwrap_or(Value::Null),
                                    "name": repo.get("name").cloned().unwrap_or(Value::Null),
                                    "project": repo
                                        .pointer("/project/name")
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();

                Ok(Value::Array(repos))
            }
        });
    }

    // azureDevops.getBranches (query)
    {
        let services = Arc::clone(&services);
        router.register_query("azureDevops.getBranches", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: AzureDevopsBranchesInput = parse_input(input)?;
                let project = validate_path_segment(&parsed.project, "project")?;
                let repository = validate_path_segment(&parsed.repository, "repository")?;

                let Some(azure_devops_id) =
                    parsed.azure_devops_id.filter(|s| !s.trim().is_empty())
                else {
                    return Ok(json!([]));
                };

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "azure_devops" az
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = az."gitProviderId"
                    WHERE az."azureDevopsId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&azure_devops_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Azure DevOps Provider not found")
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

                let (org_url, pat) = load_azure_credentials(&services, &azure_devops_id).await?;
                let path = format!(
                    "/{}/_apis/git/repositories/{}/refs?filter=heads/",
                    urlencoding::encode(&project),
                    urlencoding::encode(&repository),
                );
                let data = azure_fetch(&org_url, &pat, &path).await?;

                let branches = data
                    .get("value")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|ref_item| {
                                let name = ref_item
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .map(|s| s.strip_prefix("refs/heads/").unwrap_or(s))
                                    .unwrap_or_default();
                                json!({
                                    "name": name,
                                    "commit": {
                                        "id": ref_item
                                            .get("objectId")
                                            .cloned()
                                            .unwrap_or(Value::Null),
                                    }
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();

                Ok(Value::Array(branches))
            }
        });
    }

    // azureDevops.testConnection (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("azureDevops.testConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "gitProviders", "create")?;

                let parsed: TestAzureDevopsConnectionInput = parse_input(input)?;
                let organization_url = normalize_organization_url(&parsed.organization_url)?;
                validate_outbound_url(&organization_url, true).await?;

                let mut pat = parsed
                    .personal_access_token
                    .filter(|s| !s.is_empty());

                if let Some(azure_devops_id) =
                    parsed.azure_devops_id.filter(|s| !s.trim().is_empty())
                {
                    let row = sqlx::query(
                        r#"
                        SELECT gp."gitProviderId", gp."organizationId", gp."userId"
                        FROM "azure_devops" az
                        INNER JOIN "git_provider" gp ON gp."gitProviderId" = az."gitProviderId"
                        WHERE az."azureDevopsId" = $1
                        LIMIT 1
                        "#,
                    )
                    .bind(&azure_devops_id)
                    .fetch_optional(&services.pool)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| {
                        TrpcError::new(TrpcErrorCode::NotFound, "Azure DevOps Provider not found")
                    })?;

                    let gp_id: String = row.get("gitProviderId");
                    let gp_org_id: String = row.get("organizationId");
                    let gp_user_id: String = row.get("userId");

                    assert_git_provider_access(
                        &services.pool,
                        &session.user_id,
                        &org_id,
                        &perms,
                        &gp_id,
                        &gp_org_id,
                    )
                    .await?;

                    if pat.is_none()
                        && can_manage_provider_secrets(
                            &session.user_id,
                            &org_id,
                            &perms,
                            &gp_user_id,
                            &gp_org_id,
                        )
                    {
                        let (_stored_url, stored_pat) =
                            load_azure_credentials(&services, &azure_devops_id).await?;
                        pat = Some(stored_pat);
                    }
                }

                let pat = pat.ok_or_else(|| {
                    TrpcError::bad_request("Personal Access Token is required")
                })?;

                let data = azure_fetch(&organization_url, &pat, "/_apis/git/repositories").await?;
                let count = data
                    .get("value")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);

                Ok(Value::String(format!("Found {count} repositories")))
            }
        });
    }

    // azureDevops.update (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("azureDevops.update", move |input, ctx| {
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

                let parsed: UpdateAzureDevopsInput = parse_input(input)?;
                if parsed.azure_devops_id.trim().is_empty() || parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request(
                        "azureDevopsId and name are required",
                    ));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."userId"
                    FROM "azure_devops" az
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = az."gitProviderId"
                    WHERE az."azureDevopsId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.azure_devops_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Azure DevOps Provider not found")
                })?;

                let gp_id: String = existing.get("gitProviderId");
                let gp_org_id: String = existing.get("organizationId");
                let gp_user_id: String = existing.get("userId");

                if gp_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Azure DevOps Provider not found",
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
                        "Only the provider owner or an admin can edit it",
                    ));
                }

                let organization_url = normalize_organization_url(&parsed.organization_url)?;
                validate_outbound_url(&organization_url, true).await?;

                let enc_pat = match parsed.personal_access_token.filter(|s| !s.is_empty()) {
                    Some(raw) => Some(services.cipher.encrypt(&raw).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to encrypt secret",
                        )
                    })?),
                    None => None,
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
                    UPDATE "azure_devops"
                    SET
                        "organizationUrl" = $1,
                        "personalAccessToken" = COALESCE($2, "personalAccessToken")
                    WHERE "azureDevopsId" = $3 AND "gitProviderId" = $4
                    "#,
                )
                .bind(&organization_url)
                .bind(&enc_pat)
                .bind(&parsed.azure_devops_id)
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
