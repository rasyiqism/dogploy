//! Port of upstream `github` tRPC router (6 procedures).
//!
//! Security invariants:
//! - `githubPrivateKey`, `githubWebhookSecret`, and `githubClientSecret` are
//!   encrypted with `FieldCipher` (`enc:v1:`) on write and NEVER returned
//!   (neither plaintext nor ciphertext) in any API response.
//! - Organization scoping and `accessedGitProviders` RBAC are enforced on every
//!   query and mutation; cross-org lookups return `NOT_FOUND`.
//! - Outbound GitHub API calls validate every URL (including pagination `Link`
//!   headers) via `git_http::validate_outbound_url` (HTTPS-only, SSRF-safe) and
//!   use `git_http::build_http_client` (automatic redirects disabled).
//! - Database transactions are never held across network I/O.
//! - `update` enforces `require_sensitive_verification`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::header::{ACCEPT, AUTHORIZATION, LINK, USER_AGENT};
use reqwest::Url;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, is_api_key_request, map_db_err, parse_input, require_org_ctx,
    require_permission, require_sensitive_verification, AppServices,
};
use crate::api::git_http::{build_http_client, decrypt_secret_opt, validate_outbound_url};
use crate::api::git_provider::{
    assert_git_provider_access, can_manage_provider_secrets, get_accessible_git_provider_ids,
    parse_excluded_repositories,
};

pub const DEFAULT_GITHUB_URL: &str = "https://github.com";
pub const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com";
const GITHUB_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PAGINATION_PAGES: usize = 50;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GithubIdInput {
    github_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GithubBranchesInput {
    owner: String,
    repo: String,
    #[serde(default)]
    github_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGithubInput {
    github_id: String,
    name: String,
    #[allow(dead_code)]
    #[serde(default)]
    git_provider_id: Option<String>,
    #[serde(default)]
    github_app_name: Option<String>,
    #[serde(default)]
    github_app_id: Option<i32>,
    #[serde(default)]
    github_client_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    github_client_secret: Option<Option<String>>,
    #[serde(default)]
    github_installation_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    github_private_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    github_webhook_secret: Option<Option<String>>,
    #[serde(default)]
    github_url: Option<String>,
}

struct GithubCredentials {
    app_id: i32,
    installation_id: String,
    private_key_pem: String,
    api_base_url: String,
}

/// Normalizes a GitHub base URL to `https://<host>[:port]`.
pub fn normalize_github_url(raw: Option<&str>) -> Result<String, TrpcError> {
    let trimmed = raw.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Ok(DEFAULT_GITHUB_URL.to_owned());
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed =
        Url::parse(&with_scheme).map_err(|_| TrpcError::bad_request("Invalid GitHub URL"))?;
    if parsed.scheme() != "https" {
        return Err(TrpcError::bad_request(
            "Only https is supported for GitHub instances",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TrpcError::bad_request(
            "GitHub URL must not contain credentials",
        ));
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err(TrpcError::bad_request("Invalid GitHub URL"));
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if !host.contains('.') {
        return Err(TrpcError::bad_request(
            "GitHub URL hostname must be fully qualified",
        ));
    }
    match parsed.port() {
        Some(port) => Ok(format!("https://{host}:{port}")),
        None => Ok(format!("https://{host}")),
    }
}

/// Derives the REST API base URL for github.com, *.ghe.com, or GitHub Enterprise Server.
pub fn derive_github_api_url(github_url: Option<&str>) -> Result<String, TrpcError> {
    let normalized = normalize_github_url(github_url)?;
    let parsed =
        Url::parse(&normalized).map_err(|_| TrpcError::bad_request("Invalid GitHub URL"))?;
    let host = parsed.host_str().unwrap_or("github.com");
    if host == "github.com" || host == "www.github.com" {
        return Ok(DEFAULT_GITHUB_API_URL.to_owned());
    }
    if host == "ghe.com" || host.ends_with(".ghe.com") {
        return Ok(match parsed.port() {
            Some(port) => format!("https://api.{host}:{port}"),
            None => format!("https://api.{host}"),
        });
    }
    Ok(format!("{normalized}/api/v3"))
}

fn validate_path_segment(segment: &str, label: &str) -> Result<(), TrpcError> {
    let s = segment.trim();
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains('?')
        || s.contains('#')
        || s.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TrpcError::bad_request(format!("Invalid GitHub {label}")));
    }
    Ok(())
}

fn parse_rsa_private_key_pem(pem: &str) -> Result<RsaPrivateKey, TrpcError> {
    let trimmed = pem.trim();
    if let Ok(key) = RsaPrivateKey::from_pkcs8_pem(trimmed) {
        return Ok(key);
    }
    if let Ok(key) = RsaPrivateKey::from_pkcs1_pem(trimmed) {
        return Ok(key);
    }
    Err(TrpcError::bad_request("Invalid GitHub App private key PEM"))
}

/// Signs an RS256 GitHub App JWT (`iat = now - 60`, `exp = now + 540`, `iss = app_id`).
pub fn create_github_app_jwt(app_id: i32, private_key_pem: &str) -> Result<String, TrpcError> {
    let private_key = parse_rsa_private_key_pem(private_key_pem)?;
    let signing_key = SigningKey::<Sha256>::new(private_key);

    let now = Utc::now().timestamp();
    let header_b64 = URL_SAFE_NO_PAD.encode(
        json!({ "alg": "RS256", "typ": "JWT" })
            .to_string()
            .as_bytes(),
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        json!({
            "iat": now - 60,
            "exp": now + 9 * 60,
            "iss": app_id,
        })
        .to_string()
        .as_bytes(),
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

fn parse_next_link(header_value: &str) -> Option<String> {
    for part in header_value.split(',') {
        let mut segments = part.split(';');
        let Some(url_part) = segments.next().map(str::trim) else {
            continue;
        };
        let is_next = segments.any(|s| {
            let s = s.trim();
            s == r#"rel="next""# || s == "rel=next"
        });
        if is_next {
            if let Some(url) = url_part.strip_prefix('<').and_then(|u| u.strip_suffix('>')) {
                return Some(url.to_owned());
            }
        }
    }
    None
}

async fn exchange_installation_token(
    client: &reqwest::Client,
    creds: &GithubCredentials,
) -> Result<String, TrpcError> {
    let jwt = create_github_app_jwt(creds.app_id, &creds.private_key_pem)?;
    let token_url = format!(
        "{}/app/installations/{}/access_tokens",
        creds.api_base_url,
        urlencoding::encode(&creds.installation_id)
    );
    let validated = validate_outbound_url(&token_url, false).await?;

    let resp = client
        .post(validated)
        .header(AUTHORIZATION, format!("Bearer {jwt}"))
        .header(ACCEPT, "application/vnd.github+json")
        .header(USER_AGENT, "dogploy")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|_| TrpcError::bad_request("Failed to reach GitHub API"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        return Err(TrpcError::bad_request(format!(
            "GitHub authentication failed (HTTP {})",
            status.as_u16()
        )));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|_| TrpcError::bad_request("Invalid GitHub token response"))?;
    body.get("token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| TrpcError::bad_request("GitHub token response missing token"))
}

async fn github_get_paginated(
    creds: &GithubCredentials,
    initial_url: String,
    array_key: Option<&str>,
) -> Result<Vec<Value>, TrpcError> {
    let base_parsed =
        Url::parse(&creds.api_base_url).map_err(|_| TrpcError::bad_request("Invalid GitHub URL"))?;
    let base_origin = base_parsed.origin();

    let client = build_http_client(GITHUB_HTTP_TIMEOUT)?;
    let token = exchange_installation_token(&client, creds).await?;

    let mut results = Vec::new();
    let mut next_url = Some(initial_url);
    let mut pages = 0usize;

    while let Some(raw_url) = next_url.take() {
        pages += 1;
        if pages > MAX_PAGINATION_PAGES {
            break;
        }

        let validated = validate_outbound_url(&raw_url, false).await?;
        if validated.origin() != base_origin {
            return Err(TrpcError::bad_request(
                "GitHub pagination link changed origin",
            ));
        }

        let resp = client
            .get(validated)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, "dogploy")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|_| TrpcError::bad_request("Failed to reach GitHub API"))?;

        if !resp.status().is_success() {
            return Err(TrpcError::bad_request(format!(
                "GitHub API request failed (HTTP {})",
                resp.status().as_u16()
            )));
        }

        let link_next = resp
            .headers()
            .get(LINK)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_next_link);

        let body: Value = resp
            .json()
            .await
            .map_err(|_| TrpcError::bad_request("Invalid GitHub API response"))?;

        let items = match array_key {
            Some(key) => body.get(key).and_then(Value::as_array),
            None => body.as_array(),
        };
        if let Some(arr) = items {
            results.extend(arr.iter().cloned());
        }

        next_url = link_next;
    }

    Ok(results)
}

async fn load_github_credentials(
    services: &AppServices,
    github_id: &str,
) -> Result<GithubCredentials, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "githubAppId",
            "githubInstallationId",
            "githubPrivateKey",
            "githubUrl"
        FROM "github"
        WHERE "githubId" = $1
        LIMIT 1
        "#,
    )
    .bind(github_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Github Provider not found"))?;

    let app_id = row
        .get::<Option<i32>, _>("githubAppId")
        .ok_or_else(|| TrpcError::bad_request("Github Account not configured correctly"))?;
    let installation_id = row
        .get::<Option<String>, _>("githubInstallationId")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TrpcError::bad_request("Github Account not configured correctly"))?;
    let private_key_raw = row.get::<Option<String>, _>("githubPrivateKey");
    let private_key_pem = decrypt_secret_opt(&services.cipher, private_key_raw.as_deref())?
        .ok_or_else(|| TrpcError::bad_request("Github Account not configured correctly"))?;
    let github_url: String = row.get("githubUrl");
    let api_base_url = derive_github_api_url(Some(&github_url))?;

    Ok(GithubCredentials {
        app_id,
        installation_id,
        private_key_pem,
        api_base_url,
    })
}

/// Fetches repositories accessible to a GitHub provider identified by `gitProviderId`.
pub async fn list_repositories_for_git_provider(
    services: &AppServices,
    git_provider_id: &str,
) -> Result<Vec<Value>, TrpcError> {
    let github_id: Option<String> = sqlx::query_scalar(
        r#"SELECT "githubId" FROM "github" WHERE "gitProviderId" = $1 LIMIT 1"#,
    )
    .bind(git_provider_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(github_id) = github_id else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Github Provider not found",
        ));
    };

    let creds = load_github_credentials(services, &github_id).await?;
    let url = format!("{}/installation/repositories?per_page=100", creds.api_base_url);
    github_get_paginated(&creds, url, Some("repositories")).await
}

fn encrypt_secret_opt(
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

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // github.one (query)
    {
        let services = Arc::clone(&services);
        router.register_query("github.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GithubIdInput = parse_input(input)?;
                if parsed.github_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("githubId is required"));
                }

                // Never select or return secret columns (`githubPrivateKey`,
                // `githubWebhookSecret`, `githubClientSecret`).
                let row = sqlx::query(
                    r#"
                    SELECT
                        gh."githubId",
                        gh."githubAppName",
                        gh."githubAppId",
                        gh."githubClientId",
                        gh."githubInstallationId",
                        gh."githubUrl",
                        gh."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "github" gh
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                    WHERE gh."githubId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.github_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Github Provider not found")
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
                    "githubId": row.get::<String, _>("githubId"),
                    "githubAppName": row.get::<Option<String>, _>("githubAppName"),
                    "githubAppId": row.get::<Option<i32>, _>("githubAppId"),
                    "githubClientId": row.get::<Option<String>, _>("githubClientId"),
                    "githubClientSecret": Value::Null,
                    "githubInstallationId": row.get::<Option<String>, _>("githubInstallationId"),
                    "githubPrivateKey": Value::Null,
                    "githubWebhookSecret": Value::Null,
                    "githubUrl": row.get::<String, _>("githubUrl"),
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

    // github.githubProviders (query)
    {
        let services = Arc::clone(&services);
        router.register_query("github.githubProviders", move |_input, ctx| {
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
                        gh."githubId",
                        gh."githubUrl",
                        gp."gitProviderId",
                        gp."name" AS "gpName",
                        gp."providerType"::text AS "gpProviderType",
                        gp."createdAt" AS "gpCreatedAt",
                        gp."organizationId" AS "gpOrganizationId",
                        gp."userId" AS "gpUserId",
                        gp."sharedWithOrganization" AS "gpSharedWithOrganization"
                    FROM "github" gh
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                    WHERE gp."organizationId" = $1
                      AND gp."gitProviderId" = ANY($2)
                      AND gh."githubAppId" IS NOT NULL
                      AND gh."githubPrivateKey" IS NOT NULL
                      AND gh."githubPrivateKey" <> ''
                      AND gh."githubInstallationId" IS NOT NULL
                      AND gh."githubInstallationId" <> ''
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
                            "githubId": r.get::<String, _>("githubId"),
                            "githubUrl": r.get::<String, _>("githubUrl"),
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

    // github.getGithubRepositories (query)
    {
        let services = Arc::clone(&services);
        router.register_query("github.getGithubRepositories", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GithubIdInput = parse_input(input)?;
                if parsed.github_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("githubId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT
                        gp."gitProviderId",
                        gp."organizationId",
                        gp."excludedRepositories"
                    FROM "github" gh
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                    WHERE gh."githubId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.github_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Github Provider not found")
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

                let creds = load_github_credentials(&services, &parsed.github_id).await?;
                let url = format!("{}/installation/repositories?per_page=100", creds.api_base_url);
                let repos = github_get_paginated(&creds, url, Some("repositories")).await?;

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
                        let id_str = repo.get("id").map(|v| match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        });
                        !id_str.is_some_and(|id| excluded_ids.contains(&id))
                    })
                    .collect();

                Ok(Value::Array(filtered))
            }
        });
    }

    // github.getGithubBranches (query)
    {
        let services = Arc::clone(&services);
        router.register_query("github.getGithubBranches", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GithubBranchesInput = parse_input(input)?;
                validate_path_segment(&parsed.owner, "owner")?;
                validate_path_segment(&parsed.repo, "repo")?;

                let Some(github_id) = parsed.github_id.filter(|s| !s.trim().is_empty()) else {
                    return Ok(json!([]));
                };

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "github" gh
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                    WHERE gh."githubId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&github_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Github Provider not found")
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

                let creds = load_github_credentials(&services, &github_id).await?;
                let url = format!(
                    "{}/repos/{}/{}/branches?per_page=100",
                    creds.api_base_url,
                    urlencoding::encode(parsed.owner.trim()),
                    urlencoding::encode(parsed.repo.trim()),
                );
                let branches = github_get_paginated(&creds, url, None).await?;
                Ok(Value::Array(branches))
            }
        });
    }

    // github.testConnection (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("github.testConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let parsed: GithubIdInput = parse_input(input)?;
                if parsed.github_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("githubId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId"
                    FROM "github" gh
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                    WHERE gh."githubId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.github_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Github Provider not found")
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

                let creds = load_github_credentials(&services, &parsed.github_id).await?;
                let url = format!("{}/installation/repositories?per_page=100", creds.api_base_url);
                let repos = github_get_paginated(&creds, url, Some("repositories")).await?;
                Ok(Value::String(format!("Found {} repositories", repos.len())))
            }
        });
    }

    // github.update (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("github.update", move |input, ctx| {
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

                let parsed: UpdateGithubInput = parse_input(input)?;
                if parsed.github_id.trim().is_empty() || parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("githubId and name are required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT gp."gitProviderId", gp."organizationId", gp."userId"
                    FROM "github" gh
                    INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                    WHERE gh."githubId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.github_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Github Provider not found")
                })?;

                let gp_id: String = existing.get("gitProviderId");
                let gp_org_id: String = existing.get("organizationId");
                let gp_user_id: String = existing.get("userId");

                if gp_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Github Provider not found",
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
                        "Only the provider owner or an admin can update this GitHub provider",
                    ));
                }

                let normalized_url = match parsed.github_url.as_deref() {
                    Some(raw) => {
                        let normalized = normalize_github_url(Some(raw))?;
                        let api_url = derive_github_api_url(Some(&normalized))?;
                        validate_outbound_url(&api_url, false).await?;
                        Some(normalized)
                    }
                    None => None,
                };

                let enc_private_key = encrypt_secret_opt(&services, parsed.github_private_key)?;
                let enc_webhook_secret =
                    encrypt_secret_opt(&services, parsed.github_webhook_secret)?;
                let enc_client_secret =
                    encrypt_secret_opt(&services, parsed.github_client_secret)?;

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

                let (update_priv, priv_val) = match enc_private_key {
                    Some(v) => (true, v),
                    None => (false, None),
                };
                let (update_webhook, webhook_val) = match enc_webhook_secret {
                    Some(v) => (true, v),
                    None => (false, None),
                };
                let (update_client_secret, client_secret_val) = match enc_client_secret {
                    Some(v) => (true, v),
                    None => (false, None),
                };

                sqlx::query(
                    r#"
                    UPDATE "github"
                    SET
                        "githubAppName" = COALESCE($1, "githubAppName"),
                        "githubAppId" = COALESCE($2, "githubAppId"),
                        "githubClientId" = COALESCE($3, "githubClientId"),
                        "githubInstallationId" = COALESCE($4, "githubInstallationId"),
                        "githubUrl" = COALESCE($5, "githubUrl"),
                        "githubPrivateKey" = CASE WHEN $6 THEN $7 ELSE "githubPrivateKey" END,
                        "githubWebhookSecret" = CASE WHEN $8 THEN $9 ELSE "githubWebhookSecret" END,
                        "githubClientSecret" = CASE WHEN $10 THEN $11 ELSE "githubClientSecret" END
                    WHERE "githubId" = $12 AND "gitProviderId" = $13
                    "#,
                )
                .bind(parsed.github_app_name)
                .bind(parsed.github_app_id)
                .bind(parsed.github_client_id)
                .bind(parsed.github_installation_id)
                .bind(normalized_url)
                .bind(update_priv)
                .bind(priv_val)
                .bind(update_webhook)
                .bind(webhook_val)
                .bind(update_client_secret)
                .bind(client_secret_val)
                .bind(&parsed.github_id)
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
